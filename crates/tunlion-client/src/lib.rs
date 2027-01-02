//! tunlion-client: the client side of the local control socket.
//!
//! A running `tunlion up` daemon serves a local control channel that only its
//! own user can reach (see [`transport`]). Sibling processes ask it for things over that socket:
//! open a stream over a warm link, ping a peer, reconfigure a setting, list
//! pending requests, and so on. This crate holds those client calls. It never
//! hosts an engine: the daemon owns the mesh, and every call here is one
//! request line and one reply line to that daemon.
//!
//! The wire protocol is one JSON request line and one JSON reply line, then
//! (for the stream ops) raw bytes:
//!   client -> daemon:  {"op":"open","peer":"<name>","rport":<u16>}\n
//!   daemon -> client:  {"ok":true}\n            (then both sides pipe raw bytes)
//!                  or:  {"ok":false,"err":"..."}\n  (daemon closes; client falls back)
//!
//! The request/reply TYPES the daemon dispatches on live in
//! `filament_peerloop::control`; the server and its handlers live in the CLI.
//!
//! WHERE THE SOCKET IS: the caller says. [`Client::at`] takes a fixed path;
//! [`Client::resolving`] takes a function that is called at each connect, so
//! the path is resolved exactly when it was before this crate existed.
//!
//! PLATFORM: the channel is a unix-domain socket on unix and a named pipe on
//! Windows, behind one type ([`ControlStream`], module [`transport`]); every
//! call here is the same on both.

use std::path::PathBuf;

/// True if the warm-reuse fast path is disabled by the operator. An escape hatch
/// so a user can force every session back onto a fresh establish for debugging.
pub fn reuse_disabled() -> bool {
    std::env::var("TUNLION_NO_WARM_REUSE").map(|v| v == "1").unwrap_or(false)
}

/// A refusal the peer sent, as the daemon relayed it: the words, and the typed
/// code (wire name) and device name its frame carried. The code is never read
/// back out of the words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRefusal {
    pub reason: String,
    pub code: Option<String>,
    pub as_name: Option<String>,
}

impl PeerRefusal {
    pub fn plain(reason: impl Into<String>) -> Self {
        PeerRefusal { reason: reason.into(), code: None, as_name: None }
    }

    /// The typed parts of a daemon reply carrying `reason`.
    pub(crate) fn with_parts(reason: &str, v: &serde_json::Value) -> Self {
        PeerRefusal {
            reason: reason.to_string(),
            code: v["code"].as_str().map(str::to_string),
            as_name: v["as"].as_str().filter(|s| !s.is_empty()).map(str::to_string),
        }
    }
}

/// Why the daemon said no to a request over its links: the PEER's refusal
/// (definitive: the peer answered, a cold retry would only ask again), the
/// daemon's MISS (it holds no usable link: no warm link, no warm path, the
/// link went unresponsive; the one answer on which a caller with another way
/// takes it), or the daemon's own other no (unknown peer, not permitted, a
/// failure), which is final.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonNo {
    Peer(PeerRefusal),
    NoLink(String),
    Daemon(String),
}

impl DaemonNo {
    /// A daemon's `{"ok":false,"err":..,"code":..}` reply. The peer's refusals
    /// are the replies whose `err` is `refused: <words>`.
    /// A miss is the reply's typed `"miss": true` (`Req::reject_miss`),
    /// never read out of its words.
    pub(crate) fn from_reply(v: &serde_json::Value) -> DaemonNo {
        let err = v["err"].as_str().unwrap_or("rejected");
        match err.strip_prefix("refused:") {
            Some(words) => DaemonNo::Peer(PeerRefusal::with_parts(words.trim(), v)),
            None if v["miss"].as_bool() == Some(true) => DaemonNo::NoLink(err.to_string()),
            None => DaemonNo::Daemon(err.to_string()),
        }
    }
}

impl std::fmt::Display for PeerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::fmt::Display for DaemonNo {
    /// The words as said: the peer's reason, or the daemon's own.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DaemonNo::Peer(r) => f.write_str(&r.reason),
            DaemonNo::NoLink(words) | DaemonNo::Daemon(words) => f.write_str(words),
        }
    }
}

/// How a finished warm PTY bridge ended, as the daemon recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmPtyEnd {
    /// The peer closed the stream on a live link: the shell exited. The client
    /// is done and must not reattach.
    Exited,
    /// The peer's scoped close reason (a revoke, an expiry).
    Reason(PeerRefusal),
}

/// Read a `warm-pty-reason` reply. Pure. `None` is "nothing recorded", which
/// a client treats as a possible drop and resumes (an older daemon never
/// records an exit, so it keeps the old resume-only behavior).
pub fn parse_warm_pty_end(v: &serde_json::Value) -> Option<WarmPtyEnd> {
    if v["ok"].as_bool() != Some(true) {
        return None;
    }
    if v["exited"].as_bool() == Some(true) {
        return Some(WarmPtyEnd::Exited);
    }
    v["reason"].as_str().map(|r| WarmPtyEnd::Reason(PeerRefusal::with_parts(r, v)))
}

#[derive(Clone)]
enum SocketPath {
    Fixed(PathBuf),
    Resolve(fn() -> PathBuf),
}

/// A handle on the daemon's control socket. Cheap to build and to clone; it
/// holds no connection (each call opens its own short one).
#[derive(Clone)]
pub struct Client {
    sock: SocketPath,
    /// Whose endpoint it may be: the control socket is this user's own; a
    /// read socket may be another account's.
    peer: Peer,
}

impl Client {
    /// A client for the socket at `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Client { sock: SocketPath::Fixed(path.into()), peer: Peer::SameUser }
    }

    /// A client for a read socket at `path`, which may be `peer`'s (the
    /// system service's read socket answers any local account).
    pub fn read_socket(path: impl Into<PathBuf>, peer: Peer) -> Self {
        Client { sock: SocketPath::Fixed(path.into()), peer }
    }

    /// A client that asks `resolve` for the socket path at every connect.
    pub fn resolving(resolve: fn() -> PathBuf) -> Self {
        Client { sock: SocketPath::Resolve(resolve), peer: Peer::SameUser }
    }

    /// The socket path this client connects to.
    pub fn path(&self) -> PathBuf {
        match &self.sock {
            SocketPath::Fixed(p) => p.clone(),
            SocketPath::Resolve(f) => f(),
        }
    }
}

pub mod socket_path;
pub use socket_path::{tell_daemon_access_changed, Confirm};
pub mod transport;
pub use transport::{Access, ControlListener, ControlStream, HangupProbe, Peer};

pub use imp::{read_line, read_past_held, try_list_warm_at, try_open_at};

pub mod reply;
pub use reply::{DaemonReply, NoAnswer};

/// Is this reply line the daemon's word that it holds a warm request for a
/// link still in flight (`{"held": ...}`)? The answer follows when what it
/// waits on ends, bounded by the daemon (the link's own deadline), so a
/// client bounds only its wait for the first line and then reads on.
pub fn is_held(line: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(line).is_ok_and(|v| v.get("held").is_some())
}

/// How long past the deadline a held answer states (`answer_within_ms`) a
/// client still waits: the daemon's own bound on one pass of its loop
/// (`filament_transport::heartbeat::LOOP_ANSWER_BOUND_MS`, checked equal in
/// peerloop's tests). The daemon answers a held request on the first pass
/// after its deadline; a daemon that made no pass within this is wedged by
/// its own rule, and the verb says so instead of waiting on it.
pub const HELD_ANSWER_SLACK: std::time::Duration = std::time::Duration::from_millis(4_000);

/// What a verb says when the daemon held its request and gave no answer by
/// the deadline it stated plus [`HELD_ANSWER_SLACK`] ([`NoAnswer::HeldTooLong`]).
pub const HELD_NO_ANSWER: &str = reply::HELD_NO_ANSWER;

/// How reading past `held` lines ended without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldEnd {
    /// The socket closed or carried something unreadable.
    Closed,
    /// No answer by the stated deadline and [`HELD_ANSWER_SLACK`]
    /// ([`HELD_NO_ANSWER`]).
    NoAnswer,
}


// -------------------------------------------------------------------- impl ----
mod imp {
    use super::{reuse_disabled, Client, DaemonNo, DaemonReply, NoAnswer};
    use anyhow::{anyhow, Result};
    use serde_json::{json, Value};
    use std::path::Path;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use crate::ControlStream;

    /// Read a single newline-terminated line, byte at a time, so we never consume
    /// the raw stream bytes that follow the JSON line. Lines are tiny, so cheap.
    /// The daemon's server (in the CLI) reads requests with this too.
    pub async fn read_line<R: tokio::io::AsyncRead + Unpin>(s: &mut R, max: usize) -> Result<String> {
        let mut buf = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        loop {
            let n = s.read(&mut byte).await?;
            if n == 0 {
                return Err(anyhow!("control socket closed before newline"));
            }
            if byte[0] == b'\n' {
                break;
            }
            buf.push(byte[0]);
            if buf.len() > max {
                return Err(anyhow!("control line too long"));
            }
        }
        Ok(String::from_utf8(buf)?)
    }

    /// The daemon's answer, reading past any `held` lines (the daemon waits on
    /// a link in flight): `line` is the first line read. THE one wait on a
    /// held request, for every warm verb. It waits on the deadline the
    /// daemon stated in the held line (`answer_within_ms`) plus
    /// [`crate::HELD_ANSWER_SLACK`], never a clock of its own. Every hold
    /// states one (a build's too); a `held` line that states none is not an
    /// answer this client can wait on, and is read as the daemon failing.
    pub async fn read_past_held<R: tokio::io::AsyncRead + Unpin>(
        s: &mut R,
        mut line: String,
        max: usize,
    ) -> std::result::Result<String, crate::HeldEnd> {
        while crate::is_held(&line) {
            let next = read_line(s, max);
            line = match held_answer_within(&line) {
                Some(within) => {
                    let until = tokio::time::Instant::now() + within + crate::HELD_ANSWER_SLACK;
                    match tokio::time::timeout_at(until, next).await {
                        Ok(read) => read.map_err(|_| crate::HeldEnd::Closed)?,
                        Err(_) => return Err(crate::HeldEnd::NoAnswer),
                    }
                }
                None => return Err(crate::HeldEnd::Closed),
            };
        }
        Ok(line)
    }

    /// The deadline a `held` line states, from when it was read. Pure.
    fn held_answer_within(line: &str) -> Option<std::time::Duration> {
        serde_json::from_str::<Value>(line).ok()?["answer_within_ms"].as_u64().map(std::time::Duration::from_millis)
    }

    /// The reply line of a request whose reply is the LAST thing on the
    /// socket (`list-warm`, the pty end reason: the daemon closes after it),
    /// read in chunks. `read_line` goes a byte at a time because raw stream
    /// bytes follow its line on an open or a pty; nothing follows here, so
    /// whatever a chunk holds past the newline is dropped with the socket.
    pub(crate) async fn read_final_line<R: tokio::io::AsyncRead + Unpin>(s: &mut R, max: usize) -> Result<String> {
        let mut buf: Vec<u8> = Vec::with_capacity(2048);
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).await?;
            if n == 0 {
                return Err(anyhow!("control socket closed before newline"));
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.iter().position(|b| *b == b'\n') {
                buf.truncate(end);
                return Ok(String::from_utf8(buf)?);
            }
            if buf.len() > max {
                return Err(anyhow!("control line too long"));
            }
        }
    }

    /// How a request's reply line is read.
    #[derive(Clone, Copy)]
    pub(crate) enum Read {
        /// A byte at a time, past any `held` lines, because raw stream bytes
        /// may follow the line (an open, a pty, a dial, a stream, a
        /// bootstrap). `wait` bounds the first line; `None` waits for it.
        Line { max: usize, wait: Option<Duration> },
        /// The reply is the last thing on the socket: read in chunks within
        /// `wait`.
        Final { max: usize, wait: Duration },
        /// The first line only, a `held` line included: for a question that
        /// wants the daemon's answer now and no answer later (a forward's
        /// probe), the hold itself is the answer.
        First { max: usize },
    }

    /// The words of a daemon's "no": `err`, `error` (a sentence or the CLI's
    /// `{message}` envelope) or `refused`, as it said them.
    pub(crate) fn refusal_words(v: &Value) -> String {
        v["err"]
            .as_str()
            .or_else(|| v["error"].as_str())
            .or_else(|| v["error"]["message"].as_str())
            .or_else(|| v["refused"].as_str())
            .unwrap_or("the daemon refused and gave no reason")
            .to_string()
    }

    /// Is this parsed reply the daemon's "no"? `ok` not true, or an `ok`
    /// reply that carries a `refused` sentence (lockdown off without the
    /// owner's approval answers `{"ok":true,"live":true,"refused":..}`).
    pub(crate) fn is_refusal(v: &Value) -> bool {
        v["ok"].as_bool() != Some(true) || v["refused"].is_string()
    }

    impl Client {
        /// THE one exchange with the daemon: connect, send `req` as one line,
        /// read its answer line as `read` says, parse it. Every request this
        /// crate makes goes through here, so "no daemon", "timed out" and
        /// "could not be read" are told apart once, never guessed by a
        /// caller. The stream comes back with the reply for the ops whose
        /// socket then carries raw bytes.
        pub(crate) async fn exchange(&self, req: &Value, read: Read) -> Result<(ControlStream, Value), NoAnswer> {
            let mut s = ControlStream::connect_to(&self.path(), self.peer).await.map_err(|_| NoAnswer::NotRunning)?;
            let mut line = serde_json::to_vec(req).map_err(|_| NoAnswer::Mismatch)?;
            line.push(b'\n');
            s.write_all(&line).await.map_err(|_| NoAnswer::Mismatch)?;
            s.flush().await.map_err(|_| NoAnswer::Mismatch)?;
            let reply = match read {
                Read::Line { max, wait } => {
                    let first = match wait {
                        Some(w) => tokio::time::timeout(w, read_line(&mut s, max)).await.map_err(|_| NoAnswer::TimedOut)?,
                        None => read_line(&mut s, max).await,
                    }
                    .map_err(|_| NoAnswer::Mismatch)?;
                    read_past_held(&mut s, first, max).await.map_err(|end| match end {
                        crate::HeldEnd::NoAnswer => NoAnswer::HeldTooLong,
                        crate::HeldEnd::Closed => NoAnswer::Mismatch,
                    })?
                }
                Read::Final { max, wait } => tokio::time::timeout(wait, read_final_line(&mut s, max))
                    .await
                    .map_err(|_| NoAnswer::TimedOut)?
                    .map_err(|_| NoAnswer::Mismatch)?,
                Read::First { max } => read_line(&mut s, max).await.map_err(|_| NoAnswer::Mismatch)?,
            };
            let v: Value = serde_json::from_str(&reply).map_err(|_| NoAnswer::Mismatch)?;
            Ok((s, v))
        }

        /// One request whose answer is a JSON reply: `Answered` with the
        /// whole reply when the daemon said yes, `Refused` with its words,
        /// or `NoAnswer` with why.
        pub(crate) async fn ask(&self, req: &Value, read: Read) -> DaemonReply<Value> {
            match self.exchange(req, read).await {
                Err(why) => DaemonReply::NoAnswer(why),
                Ok((_, v)) if is_refusal(&v) => DaemonReply::Refused(refusal_words(&v)),
                Ok((_, v)) => DaemonReply::Answered(v),
            }
        }

        /// One request whose yes leaves the socket carrying a stream (an
        /// open, a dial, a pty, a stream): the socket and the reply, the
        /// daemon's or the peer's refusal, or no answer.
        async fn ask_stream(&self, req: &Value, read: Read) -> DaemonReply<(ControlStream, Value), DaemonNo> {
            if reuse_disabled() {
                return DaemonReply::NoAnswer(NoAnswer::NotUsed);
            }
            match self.exchange(req, read).await {
                Err(why) => DaemonReply::NoAnswer(why),
                Ok((s, v)) if v["ok"].as_bool() == Some(true) => DaemonReply::Answered((s, v)),
                Ok((_, v)) => DaemonReply::Refused(DaemonNo::from_reply(&v)),
            }
        }

        /// A read verb (`{"op":"read","verb":..}`) on a read socket or the
        /// control socket: the verb's value (`{"ok":true,"value":..}`), the
        /// daemon's `error` words, or no answer. The daemon builds the value
        /// from its own stores; a caller builds it itself only on no answer.
        pub async fn read_verb(&self, wire: &Value) -> DaemonReply<Value> {
            self.ask(wire, Read::Line { max: 32 * 1024 * 1024, wait: Some(Duration::from_secs(30)) })
                .await
                .map(|v| v["value"].clone())
        }

        /// Cheap probe: is a local `up` daemon listening on the control socket? Lets
        /// callers (e.g. `forward`) tell "ride the warm link" from "cold-establish as
        /// a new identity" UP FRONT, so they can report the right ready-state and not
        /// surprise the user with a second presence on the peer. It asks nothing:
        /// a bare connect the daemon accepts then drops on our disconnect (its
        /// reader just sees EOF). Honors the warm-reuse opt-out.
        pub async fn daemon_present(&self) -> bool {
            if reuse_disabled() {
                return false;
            }
            ControlStream::connect(&self.path()).await.is_ok()
        }

        /// DIAL `peer`'s OVERLAY address:`port` through the daemon's L3 plane
        /// (an `expose`d overlay service, which an L2 loopback open cannot reach), and
        /// on a userspace node the only way to reach `<device>:port` at all. The
        /// daemon resolves `peer` to its verified overlay address itself (never client-
        /// asserted). The bridged socket, the daemon's no (unknown peer, the dial
        /// refused or timed out), or no answer.
        pub async fn try_dial_reason(&self, peer: &str, port: u16) -> DaemonReply<ControlStream, DaemonNo> {
            let req = json!({ "op": "dial", "peer": peer, "port": port });
            self.ask_stream(&req, Read::Line { max: 4096, wait: None }).await.map(|(s, _)| s)
        }

        /// Open an L2 stream to `peer:rport` THROUGH a local daemon's warm
        /// link: the socket (positioned for raw bytes), the daemon's no (a
        /// `Peer` refusal is the peer's answer and definitive), or no answer.
        pub async fn try_open_reason(&self, peer: &str, rport: u16) -> DaemonReply<ControlStream, DaemonNo> {
            let req = json!({ "op": "open", "peer": peer, "rport": rport });
            self.ask_stream(&req, Read::Line { max: 4096, wait: None }).await.map(|(s, _)| s)
        }

        /// One probe open of `peer`:`rport` through the daemon's warm link,
        /// closed at once: answered (the peer accepted), refused (the peer's
        /// or the daemon's no), or no answer.
        ///
        /// A daemon that holds the open (the peer's link is in flight) has no
        /// answer now: that is "no link yet", said with the hold's words, and
        /// the probe does not wait for the hold's deadline. The forward then
        /// listens and opens the link on its first connection, whose own open
        /// is held as any other.
        pub async fn forward_probe(&self, peer: &str, rport: u16) -> DaemonReply<(), DaemonNo> {
            if reuse_disabled() {
                return DaemonReply::NoAnswer(NoAnswer::NotUsed);
            }
            let req = json!({ "op": "open", "peer": peer, "rport": rport });
            // Dropping the socket closes the bridged stream, or ends the hold.
            match self.exchange(&req, Read::First { max: 4096 }).await {
                Err(why) => DaemonReply::NoAnswer(why),
                Ok((_, v)) if v.get("held").is_some() => {
                    DaemonReply::Refused(DaemonNo::NoLink(v["held"].as_str().unwrap_or("its link is in flight").to_string()))
                }
                Ok((_, v)) if v["ok"].as_bool() == Some(true) => DaemonReply::Answered(()),
                Ok((_, v)) => DaemonReply::Refused(DaemonNo::from_reply(&v)),
            }
        }

        /// Open a PTY shell on `peer` THROUGH a local daemon's warm link.
        /// `session` keys the peer's persistent PTY for reattach. `cmd` is
        /// non-empty for one-shot exec (mirrors the cold pty-open cmd field).
        ///
        /// A `DaemonNo::Peer` refusal is DEFINITIVE and the caller must not
        /// retry cold: the peer has already answered, and a cold retry only
        /// converts a clear refusal into a connect timeout.
        ///
        /// `ask`, when given, is carried as the request's `ask` field.
        #[allow(clippy::too_many_arguments)]
        pub async fn try_pty_reason(
            &self,
            peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str, keep: bool,
            ask: Option<Value>,
            account: Option<&str>,
            resume_from: Option<u64>,
        ) -> DaemonReply<ControlStream, DaemonNo> {
            let mut req = json!({ "op": "pty", "peer": peer, "session": session, "cols": cols, "rows": rows, "term": term });
            // #927: a named session outlives its client; the bridge detaches it.
            if keep {
                req["keep"] = json!(true);
            }
            // A reattach of a session this client already showed `n` bytes of:
            // resume-only (never a fresh shell), replaying only what it missed.
            if let Some(n) = resume_from {
                req["resume_from"] = json!(n);
            }
            if !cmd.is_empty() {
                req["cmd"] = json!(cmd);
            }
            if let Some(ask) = ask {
                req["ask"] = ask;
            }
            if let Some(account) = account {
                req["as"] = json!(account);
            }
            self.ask_stream(&req, Read::Line { max: 4096, wait: None }).await.map(|(s, _)| s)
        }

        /// The scoped reason a finished warm PTY bridge recorded:
        /// `Answered(None)` when it recorded nothing (a clean end). The
        /// daemon stores it around the bridge's socket close, so poll
        /// briefly while it answers "nothing yet".
        pub async fn warm_pty_end_reason(&self, session: &str) -> DaemonReply<Option<crate::WarmPtyEnd>> {
            let mut last = DaemonReply::Answered(None);
            for attempt in 0..6 {
                last = self.warm_pty_end_reason_once(session).await;
                if !matches!(last, DaemonReply::Answered(None)) {
                    return last;
                }
                if attempt < 5 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            last
        }

        async fn warm_pty_end_reason_once(&self, session: &str) -> DaemonReply<Option<crate::WarmPtyEnd>> {
            if reuse_disabled() {
                return DaemonReply::NoAnswer(NoAnswer::NotUsed);
            }
            let req = json!({ "op": "warm-pty-reason", "session": session });
            match self.exchange(&req, Read::Final { max: 4096, wait: Duration::from_secs(1) }).await {
                Err(why) => DaemonReply::NoAnswer(why),
                Ok((_, v)) if v["ok"].as_bool() != Some(true) => DaemonReply::Refused(refusal_words(&v)),
                Ok((_, v)) => DaemonReply::Answered(crate::parse_warm_pty_end(&v)),
            }
        }

        /// Relay a window-size change to an already-open warm PTY (by `session`),
        /// over a fresh short control connection. It reads no reply: the
        /// daemon sends none.
        pub async fn try_resize(&self, session: &str, cols: u16, rows: u16) {
            if reuse_disabled() {
                return;
            }
            let Ok(mut s) = ControlStream::connect(&self.path()).await else { return };
            let req = json!({ "op": "resize", "session": session, "cols": cols, "rows": rows });
            if let Ok(mut line) = serde_json::to_vec(&req) {
                line.push(b'\n');
                let _ = s.write_all(&line).await;
                let _ = s.flush().await;
            }
        }

        /// Ask the daemon to open ONE stream to `peer` over the link it holds
        /// (`open` is the open frame without its `sid`), and hand it over:
        /// the stream with the peer's ack, the peer's refusal (final) or the
        /// daemon's no (it holds no link; the caller may use another way if
        /// the peer has one), or no answer. After `Answered`, send ONE line
        /// back (`{}` or `{"control": {...}}`, a frame the daemon sends now
        /// the ack is in), then the socket carries the stream's raw bytes.
        pub async fn try_stream(&self, peer: &str, open: &Value) -> DaemonReply<(ControlStream, Value), DaemonNo> {
            let req = json!({ "op": "stream", "peer": peer, "open": open });
            self.ask_stream(&req, Read::Line { max: 64 * 1024, wait: Some(Duration::from_secs(25)) })
                .await
                .map(|(s, v)| (s, v["ack"].clone()))
        }

        /// Run the ssh `shell-bootstrap` THROUGH a local daemon's warm link: the
        /// daemon asks `peer` for its ssh host keys over its existing link (no cold
        /// establish) and relays the peer's verdict. `Answered` with the peer's
        /// verdict as sent: the ack (`{"ok":true,"hostkeys":[...],"user":...}`)
        /// or its refusal relayed whole (`denied`). `Refused` is the daemon's
        /// own no (no link, or [`crate::HELD_NO_ANSWER`]'s hold); `NoAnswer`
        /// is why nothing came. Bounded: a hung peer must not stall ssh.
        pub async fn try_bootstrap(&self, peer: &str, ssh_port: u16, account: Option<&str>) -> DaemonReply<Value, DaemonNo> {
            if reuse_disabled() {
                return DaemonReply::NoAnswer(NoAnswer::NotUsed);
            }
            let mut req = json!({ "op": "bootstrap", "peer": peer, "ssh_port": ssh_port });
            if let Some(account) = account {
                req["as"] = json!(account);
            }
            match self.exchange(&req, Read::Line { max: 8192, wait: Some(Duration::from_secs(15)) }).await {
                Err(why) => DaemonReply::NoAnswer(why),
                Ok((_, v)) if v["ok"].as_bool() == Some(true) || v["denied"].as_bool() == Some(true) => {
                    DaemonReply::Answered(v)
                }
                Ok((_, v)) => DaemonReply::Refused(DaemonNo::from_reply(&v)),
            }
        }

        /// Ask the daemon to get a lockdown-off challenge from the owner's own
        /// device `peer` (no `approval`), or to send it the owner's approval.
        pub async fn try_remote_lockdown(&self, peer: &str, approval: Option<&Value>) -> DaemonReply<Value> {
            let req = json!({ "op": "remote-lockdown", "peer": peer, "approval": approval });
            self.ask(&req, Read::Line { max: 8192, wait: Some(Duration::from_secs(8)) }).await
        }

        /// Ask a local daemon what its warm link to `peer` looks like (for
        /// `tunlion ping`): the facts JSON (`{"ok":true,"warm":true,"route":…,
        /// "remote_addr":…,"rtt_ms":…,"direct":…,"verified":…}`) when it holds a
        /// live link; its words when it does not (`no warm link` when it holds no
        /// link to `peer`'s daemon, `warm link did not answer` when that link
        /// stayed silent); or no answer. Bounded so a wedged daemon can't hang
        /// ping.
        pub async fn try_ping(&self, peer: &str) -> DaemonReply<Value> {
            if reuse_disabled() {
                return DaemonReply::NoAnswer(NoAnswer::NotUsed);
            }
            let req = json!({ "op": "ping", "peer": peer });
            self.ask(&req, Read::Line { max: 4096, wait: Some(Duration::from_secs(4)) }).await
        }

        /// Tell a running `up` daemon that setting `key` changed, so it re-reads its
        /// prefs and applies the change to its live state (the `tunlion set` live
        /// path): `{"ok":true,"live":<bool>}`. Bounded so a wedged daemon can't
        /// hang `tunlion set`. `value` is carried for a change the daemon acts on
        /// as sent (`lockdown`: it ends every served session before it answers).
        pub async fn try_reconfigure_to(&self, key: &str, value: Option<&str>) -> DaemonReply<Value> {
            self.try_reconfigure_with(key, value, None).await
        }

        /// [`Client::try_reconfigure_to`] with the owner's approval for
        /// turning lockdown off (a missing or wrong approval is `Refused`).
        pub async fn try_reconfigure_with(&self, key: &str, value: Option<&str>, approval: Option<&Value>) -> DaemonReply<Value> {
            let req = json!({ "op": "reconfigure", "key": key, "value": value, "approval": approval });
            self.ask(&req, Read::Line { max: 4096, wait: Some(Duration::from_secs(4)) }).await
        }

        // Arm the local daemon for enrollment: tell it an auth key is outstanding.
        //
        // REMOVED (#205/#211): arming no longer goes through IPC at all. The mint
        // writes armed.json directly and the daemon's per-tick arm-gate reads it.

        /// Ask the running daemon to re-read `expose.json` and reconcile its overlay
        /// listeners (used by `tunlion expose`/`unexpose`):
        /// `{"ok":true,"live":<bool>,"count":<n>}`.
        pub async fn try_reload_expose(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "reload-expose" }), Read::Line { max: 4096, wait: Some(Duration::from_secs(4)) }).await
        }

        /// Ask the running daemon for its LIVE L3 state: the `l3` object
        /// (`{"state":"ready|starting|down","mode":"kernel|userspace|none",
        /// "reason":...}`).
        pub async fn try_l3_state(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "l3-state" }), Read::Line { max: 4096, wait: Some(Duration::from_millis(1500)) })
                .await
                .map(|v| v["l3"].clone())
        }

        /// Wake the running daemon so it re-runs its arm gate immediately (see
        /// ReqKind::Wake). Short: with no answer the next tick does the work.
        pub async fn try_wake(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "wake" }), Read::Line { max: 256, wait: Some(Duration::from_millis(1500)) }).await
        }

        /// Ask the running daemon of an ephemeral device to tell its owner it is
        /// leaving (ReqKind::Depart): `{"ok":true,"told":<n>}`.
        pub async fn try_depart(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "depart" }), Read::Line { max: 1024, wait: Some(Duration::from_secs(10)) }).await
        }

        /// Tell the running daemon the device store changed by a forget or a
        /// revoke, and wait for it to apply that: re-read the store, close every
        /// link the change ends, drop the forgotten channels. Replies
        /// `{"ok":true,"closed":<n>}` once done. The daemon would notice the
        /// change on its own within a few seconds; asking is what lets the
        /// command say "in effect now" and mean it.
        pub async fn try_revocation_sync(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "revocation-sync" }), Read::Line { max: 1024, wait: Some(Duration::from_secs(5)) }).await
        }

        /// Tell the daemon the access store changed and wait for its answer,
        /// which comes when every link it told has confirmed or is gone (a
        /// membership change), so there is no number to wait for.
        pub async fn try_access_sync(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "access-sync" }), Read::Line { max: 64 * 1024, wait: None }).await
        }

        /// The same `access-sync`, for a writer that is not done yet: the
        /// daemon starts the members' fanout when the request arrives, so this
        /// returns once the request is written, without waiting for the
        /// members' confirmations (the daemon's reply to a closed socket is
        /// dropped). `Answered(())` once a daemon took the request.
        pub async fn notify_access_sync(&self) -> DaemonReply<()> {
            let Ok(mut s) = ControlStream::connect(&self.path()).await else {
                return DaemonReply::NoAnswer(NoAnswer::NotRunning);
            };
            let Ok(mut line) = serde_json::to_vec(&json!({ "op": "access-sync" })) else {
                return DaemonReply::NoAnswer(NoAnswer::Mismatch);
            };
            line.push(b'\n');
            if s.write_all(&line).await.is_ok() && s.flush().await.is_ok() {
                DaemonReply::Answered(())
            } else {
                DaemonReply::NoAnswer(NoAnswer::Mismatch)
            }
        }

        /// Ask a running `up` daemon to RELOAD onto a freshly `tunlion update`d binary
        /// with no manual restart and no sudo. The daemon gracefully shuts down (the
        /// same path a `systemctl restart` / SIGTERM takes, which cleanly closes the
        /// QUIC links so peers re-establish and L3 recovers) and its supervisor
        /// (systemd `Restart=always`) starts it again on the new binary with fresh
        /// AmbientCapabilities. `{"ok":true,"reloading":true}` when it will do
        /// so, `{"ok":true,"reloading":false,...}` when it is NOT under a supervisor
        /// (exiting would leave it down, so it declines).
        pub async fn try_reload(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "reload" }), Read::Line { max: 4096, wait: Some(Duration::from_secs(4)) }).await
        }

        /// Ask the daemon to mount a remote directory via sshfs. The daemon spawns
        /// sshfs, tracks the mount, and monitors its health centrally.
        pub async fn try_mount(&self, peer: &str, remote: &str, local: &str, read_only: bool, auto_restore: bool, port: u16) -> DaemonReply<Value> {
            let req = json!({ "op": "mount", "peer": peer, "remote": remote, "local": local, "read_only": read_only, "auto_restore": auto_restore, "port": port });
            self.ask(&req, Read::Line { max: 8192, wait: Some(Duration::from_secs(15)) }).await
        }

        /// Ask the daemon to unmount a tunlion mount point.
        pub async fn try_unmount(&self, target: &str) -> DaemonReply<Value> {
            let req = json!({ "op": "unmount", "target": target });
            self.ask(&req, Read::Line { max: 8192, wait: Some(Duration::from_secs(15)) }).await
        }

        /// Does the daemon ANSWER on its control socket within `wait`? A live pid
        /// is not an answer: a SIGSTOPped daemon keeps its pid (and the kernel even
        /// accepts the connect into the listen backlog), and `status` reported it
        /// "up". Any well-formed reply, even a refusal, is an answer
        /// (`Answered(())`); otherwise why none came.
        pub async fn daemon_responds(&self, wait: Duration) -> DaemonReply<()> {
            match self.exchange(&json!({ "op": "cap-status" }), Read::Line { max: 4096, wait: Some(wait) }).await {
                Ok(_) => DaemonReply::Answered(()),
                Err(why) => DaemonReply::NoAnswer(why),
            }
        }

        /// Ask the daemon for its live capability shadow counters and its
        /// health report (`{"ok":true,"counts":{...},...}`). A fresh process has
        /// zero counters; only the running daemon (`tunlion up`) accumulates
        /// them across live opens.
        pub async fn try_cap_status(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "cap-status" }), Read::Line { max: 4096, wait: Some(Duration::from_secs(4)) }).await
        }

        /// Ask the daemon for the list of pending consent requests.
        pub async fn try_list_pending(&self) -> DaemonReply<Value> {
            self.ask(&json!({ "op": "list-pending" }), Read::Line { max: 8192, wait: Some(Duration::from_secs(4)) }).await
        }

        /// Snapshot warm links already held by the daemon. This never establishes a
        /// link or probes a peer.
        pub async fn try_list_warm(&self) -> DaemonReply<Value> {
            try_list_warm_at(&self.path()).await
        }

        /// Ask our daemon to broker a private rendezvous with a fleet sibling:
        /// the one-time secret both ends will meet on, the daemon's no, or no
        /// answer (the caller then finds the peer itself).
        ///
        /// A daemon that answers "no verified link" is reporting a link it had and
        /// lost (a transport can die after the daemon's last health scan) rather
        /// than a peer that was never known. Wait a bounded window for the warm
        /// re-dial to restore that verified link, then give the same answer. Every
        /// attempt still requires the daemon's live verified link: this retries the
        /// request, never the authentication.
        pub async fn try_fleet_rendezvous(&self, name: &str) -> DaemonReply<String> {
            const RETRY_WINDOW: Duration = Duration::from_secs(12);
            const RETRY_STEP: Duration = Duration::from_millis(500);
            let deadline = tokio::time::Instant::now() + RETRY_WINDOW;
            loop {
                let reply = self.fleet_rendezvous_once(name).await;
                let no_link = matches!(&reply, DaemonReply::Refused(why) if why.starts_with("no verified link"));
                if no_link && tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(RETRY_STEP).await;
                    continue;
                }
                return reply;
            }
        }

        async fn fleet_rendezvous_once(&self, name: &str) -> DaemonReply<String> {
            let req = json!({ "op": "fleet-rendezvous", "name": name });
            match self.ask(&req, Read::Line { max: 4096, wait: Some(Duration::from_secs(5)) }).await {
                DaemonReply::Answered(v) => match v["secret"].as_str() {
                    Some(secret) if !secret.is_empty() => DaemonReply::Answered(secret.to_string()),
                    _ => DaemonReply::NoAnswer(NoAnswer::Mismatch),
                },
                DaemonReply::Refused(why) => DaemonReply::Refused(why),
                DaemonReply::NoAnswer(why) => DaemonReply::NoAnswer(why),
            }
        }

        /// Ask the daemon to approve a pending request by id.
        pub async fn try_approve_request(&self, id: u64, allow: &str, expires: Option<u64>) -> DaemonReply<Value> {
            let req = match expires {
                Some(e) => json!({ "op": "approve-request", "id": id, "allow": allow, "expires": e }),
                None => json!({ "op": "approve-request", "id": id, "allow": allow, "never": true }),
            };
            self.ask(&req, Read::Line { max: 4096, wait: Some(Duration::from_secs(4)) }).await
        }

        /// Ask the daemon to deny a pending request by id.
        pub async fn try_deny_request(&self, id: u64) -> DaemonReply<Value> {
            let req = json!({ "op": "deny-request", "id": id });
            self.ask(&req, Read::Line { max: 4096, wait: Some(Duration::from_secs(4)) }).await
        }
    }

    /// `try_open_reason` against an explicit socket path (hermetic tests).
    pub async fn try_open_at(path: &Path, peer: &str, rport: u16) -> DaemonReply<ControlStream, DaemonNo> {
        Client::at(path).try_open_reason(peer, rport).await
    }

    /// `try_list_warm` against an explicit socket path (hermetic tests). The
    /// reply carries the daemon's answers about the access store (device
    /// records included) beside the links: bounded, not small.
    pub async fn try_list_warm_at(path: &Path) -> DaemonReply<Value> {
        Client::at(path).ask(&json!({ "op": "list-warm" }), Read::Final { max: 4 << 20, wait: Duration::from_secs(1) }).await
    }
}

// ------------------------------------------------------------------ tests ----
#[cfg(test)]
mod tests {
    use super::*;

    /// A held line states its answer's deadline, and the client waits on that
    /// plus the daemon's loop slack, not on a clock of its own: a daemon that
    /// stated 20 s and never answers ends the wait then, with the plain
    /// sentence; an answer that does come is read; a closed socket is said.
    /// Time is paused, so the seconds pass at once.
    #[tokio::test(start_paused = true)]
    async fn a_held_request_waits_on_the_deadline_the_daemon_stated() {
        use tokio::io::AsyncWriteExt;
        let (mut daemon, mut client) = tokio::io::duplex(1024);
        let started = tokio::time::Instant::now();
        let got = read_past_held(&mut client, r#"{"held":"its link is in flight","answer_within_ms":20000}"#.to_string(), 4096).await;
        assert_eq!(got, Err(HeldEnd::NoAnswer));
        let waited = started.elapsed();
        assert!(
            waited >= std::time::Duration::from_secs(20) + HELD_ANSWER_SLACK && waited < std::time::Duration::from_secs(25),
            "waited the stated deadline and the slack, no more: {waited:?}"
        );
        assert!(!HELD_NO_ANSWER.chars().any(|c| c.is_ascii_digit()), "the sentence names no number of its own");
        daemon.write_all(b"{\"held\":\"again\",\"answer_within_ms\":5}\n{\"ok\":true}\n").await.unwrap();
        let got = read_past_held(&mut client, r#"{"held":"x","answer_within_ms":1000}"#.to_string(), 4096).await;
        assert_eq!(got.as_deref(), Ok(r#"{"ok":true}"#), "the answer after held lines is read");
        drop(daemon);
        assert_eq!(read_past_held(&mut client, r#"{"held":"x","answer_within_ms":1000}"#.to_string(), 4096).await, Err(HeldEnd::Closed));
        // Every hold states its deadline (a build's too); a held line that
        // states none is never waited on, even with the daemon still there
        // (review of merge/0910-roots, M3: it was waited on forever).
        let (_open, mut waiting) = tokio::io::duplex(64);
        let got = tokio::time::timeout(std::time::Duration::from_secs(3600), read_past_held(&mut waiting, r#"{"held":"x"}"#.to_string(), 4096)).await;
        assert_eq!(got, Ok(Err(HeldEnd::Closed)), "a held line with no deadline was waited on");
    }

    /// A reply that is the last thing on the socket is read in a couple of
    /// reads, not one read (one system call) per byte: `list-warm` answers
    /// about 1.2 KB and was read 1200 times, twice per command.
    #[tokio::test]
    async fn a_final_reply_line_is_read_buffered_not_a_byte_at_a_time() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, ReadBuf};
        struct Counting { data: std::io::Cursor<Vec<u8>>, reads: usize }
        impl AsyncRead for Counting {
            fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
                self.reads += 1;
                let room = buf.remaining();
                let mut tmp = vec![0u8; room];
                let n = std::io::Read::read(&mut self.data, &mut tmp).unwrap();
                buf.put_slice(&tmp[..n]);
                Poll::Ready(Ok(()))
            }
        }
        let body = format!("{{\"ok\":true,\"pad\":\"{}\"}}\n", "x".repeat(1200));
        let mut r = Counting { data: std::io::Cursor::new(body.clone().into_bytes()), reads: 0 };
        let line = imp::read_final_line(&mut r, 16384).await.unwrap();
        assert_eq!(line, body.trim_end());
        assert!(r.reads <= 3, "{} reads for one reply line", r.reads);
    }

    use serde_json::{json, Value};
    use tokio::io::AsyncWriteExt;
    use crate::{Access, ControlListener};

    fn scratch_sock(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tlc-{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("c.sock");
        let _ = std::fs::remove_file(&p);
        p
    }

    /// Serve ONE connection: record the request line, answer `reply`.
    async fn one_shot(path: &std::path::Path, reply: &'static str) -> tokio::task::JoinHandle<String> {
        let mut listener = ControlListener::bind(path, Access::Owner).unwrap();
        tokio::spawn(async move {
            let mut s = listener.accept().await.unwrap();
            let line = read_line(&mut s, 1 << 20).await.unwrap();
            s.write_all(reply.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            line
        })
    }

    fn parsed(line: String) -> Value {
        serde_json::from_str(&line).unwrap()
    }

    #[test]
    fn warm_pty_reason_replies_parse() {
        assert_eq!(parse_warm_pty_end(&json!({"ok": true, "exited": true})), Some(WarmPtyEnd::Exited));
        assert_eq!(
            parse_warm_pty_end(&json!({"ok": true, "reason": "revoked"})),
            Some(WarmPtyEnd::Reason(PeerRefusal::plain("revoked")))
        );
        assert_eq!(parse_warm_pty_end(&json!({"ok": true})), None);
        assert_eq!(parse_warm_pty_end(&json!({"ok": false, "exited": true})), None);
    }

    /// A resolving client asks for the path at every call, not once.
    #[test]
    fn resolving_client_resolves_at_each_call() {
        fn p() -> PathBuf {
            PathBuf::from("/x/control.sock")
        }
        assert_eq!(Client::resolving(p).path(), PathBuf::from("/x/control.sock"));
        assert_eq!(Client::at("/y/c.sock").path(), PathBuf::from("/y/c.sock"));
    }

    /// No socket: every call is "not running", never an error, a hang, a
    /// refusal or an empty answer.
    #[tokio::test]
    async fn no_daemon_is_not_running() {
        let c = Client::at(scratch_sock("none"));
        let not_running = DaemonReply::NoAnswer(NoAnswer::NotRunning);
        assert_eq!(c.try_cap_status().await, not_running);
        assert_eq!(c.try_list_pending().await, not_running);
        assert_eq!(c.try_list_warm().await, not_running);
        assert_eq!(c.try_reconfigure_to("x", None).await, not_running);
        assert_eq!(c.try_fleet_rendezvous("x").await, DaemonReply::NoAnswer(NoAnswer::NotRunning));
        assert_eq!(c.try_ping("x").await, not_running);
        assert_eq!(c.daemon_responds(std::time::Duration::from_millis(200)).await, DaemonReply::NoAnswer(NoAnswer::NotRunning));
        assert!(matches!(c.try_open_reason("x", 22).await, DaemonReply::NoAnswer(NoAnswer::NotRunning)));
    }

    /// The daemon's "no" is a refusal with its words, never read as "no
    /// daemon": `tunlion set` said "the running daemon did not answer" when
    /// it had refused.
    #[tokio::test]
    async fn a_refusal_is_not_read_as_no_daemon() {
        let p = scratch_sock("refused");
        let srv = one_shot(&p, "{\"ok\":false,\"err\":\"no such key\"}\n").await;
        assert_eq!(Client::at(&p).try_reconfigure_to("x", None).await, DaemonReply::Refused("no such key".into()));
        srv.await.unwrap();
        // Lockdown off without the owner's approval answers ok with `refused`.
        let p = scratch_sock("refused-ok");
        let srv = one_shot(&p, "{\"ok\":true,\"live\":true,\"refused\":\"not approved\"}\n").await;
        assert_eq!(
            Client::at(&p).try_reconfigure_with("lockdown", Some("off"), None).await,
            DaemonReply::Refused("not approved".into())
        );
        srv.await.unwrap();
    }

    /// A daemon that takes the request and says nothing timed out; one that
    /// says something unreadable is a mismatch. Neither is "not running".
    #[tokio::test]
    async fn silence_and_garbage_are_told_apart() {
        let p = scratch_sock("silent");
        let mut listener = ControlListener::bind(&p, Access::Owner).unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let mut s = listener.accept().await.unwrap();
            let _ = read_line(&mut s, 1 << 20).await.unwrap();
            let _ = done_rx.await;
        });
        assert_eq!(Client::at(&p).try_l3_state().await, DaemonReply::NoAnswer(NoAnswer::TimedOut));
        let _ = done_tx.send(());
        srv.await.unwrap();

        let p = scratch_sock("garbage");
        let srv = one_shot(&p, "not json\n").await;
        assert_eq!(Client::at(&p).try_cap_status().await, DaemonReply::NoAnswer(NoAnswer::Mismatch));
        srv.await.unwrap();
    }

    /// The request line is the wire contract with the daemon's parser: pin
    /// the fields a few ops send.
    #[tokio::test]
    async fn request_lines_are_pinned() {
        let p = scratch_sock("ping");
        let srv = one_shot(&p, "{\"ok\":true,\"warm\":true}\n").await;
        let DaemonReply::Answered(v) = Client::at(&p).try_ping("box").await else { panic!("answered") };
        assert_eq!(v["warm"], Value::Bool(true));
        assert_eq!(parsed(srv.await.unwrap()), json!({"op": "ping", "peer": "box"}));

        let p = scratch_sock("approve");
        let srv = one_shot(&p, "{\"ok\":true}\n").await;
        assert!(matches!(Client::at(&p).try_approve_request(7, "shell", None).await, DaemonReply::Answered(_)));
        assert_eq!(
            parsed(srv.await.unwrap()),
            json!({"op": "approve-request", "id": 7, "allow": "shell", "never": true})
        );

        let p = scratch_sock("reconf");
        let srv = one_shot(&p, "{\"ok\":false,\"err\":\"no\"}\n").await;
        assert_eq!(Client::at(&p).try_reconfigure_to("lockdown", Some("on")).await, DaemonReply::Refused("no".into()));
        assert_eq!(
            parsed(srv.await.unwrap()),
            json!({"op": "reconfigure", "key": "lockdown", "value": "on", "approval": null})
        );
    }

    /// A writer that is not done yet tells the daemon with the same
    /// `access-sync` request and returns once it is written: it never waits
    /// for the reply, which comes only when every member has confirmed.
    #[tokio::test]
    async fn notify_access_sync_writes_the_request_and_does_not_wait_for_a_reply() {
        let p = scratch_sock("notify-sync");
        let mut listener = ControlListener::bind(&p, Access::Owner).unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let mut s = listener.accept().await.unwrap();
            let line = read_line(&mut s, 1 << 20).await.unwrap();
            let _ = seen_tx.send(line);
            // Hold the connection open and silent, as a daemon waiting on
            // its members does.
            let _ = done_rx.await;
        });
        let sent = tokio::time::timeout(std::time::Duration::from_secs(2), Client::at(&p).notify_access_sync())
            .await
            .expect("returned without a reply");
        assert_eq!(sent, DaemonReply::Answered(()), "a listening daemon took the request");
        assert_eq!(parsed(seen_rx.await.unwrap()), json!({"op": "access-sync"}));
        let _ = done_tx.send(());
        srv.await.unwrap();
        assert_eq!(
            Client::at(scratch_sock("notify-none")).notify_access_sync().await,
            DaemonReply::NoAnswer(NoAnswer::NotRunning),
            "no daemon: not running"
        );
    }

    /// A refusal carries the daemon's reason through; `refused:` is the
    /// peer's definitive answer for a forward probe.
    #[tokio::test]
    async fn refusals_carry_the_reason() {
        let p = scratch_sock("refuse");
        let srv = one_shot(&p, "{\"ok\":false,\"err\":\"refused: not allowed\"}\n").await;
        let r = Client::at(&p).forward_probe("box", 22).await;
        assert_eq!(r, DaemonReply::Refused(DaemonNo::Peer(PeerRefusal::plain("not allowed"))));
        assert_eq!(parsed(srv.await.unwrap()), json!({"op": "open", "peer": "box", "rport": 22}));
    }

    /// A miss is the reply's typed `miss`, not its words: the same words
    /// without it are the daemon's own no, which no caller falls back on.
    #[tokio::test]
    async fn a_miss_is_typed_apart_from_the_daemons_own_no() {
        let p = scratch_sock("miss");
        let srv = one_shot(&p, "{\"ok\":false,\"err\":\"no warm link to that peer\",\"miss\":true}\n").await;
        assert_eq!(
            Client::at(&p).try_bootstrap("box", 22, None).await,
            DaemonReply::Refused(DaemonNo::NoLink("no warm link to that peer".into()))
        );
        srv.await.unwrap();
        let p = scratch_sock("own-no");
        let srv = one_shot(&p, "{\"ok\":false,\"err\":\"no warm link to that peer\"}\n").await;
        assert_eq!(
            Client::at(&p).try_bootstrap("box", 22, None).await,
            DaemonReply::Refused(DaemonNo::Daemon("no warm link to that peer".into()))
        );
        srv.await.unwrap();
    }

    /// A forward's probe asks whether the peer takes the port now; a daemon
    /// that holds it (the peer's link is in flight) has no answer now, and
    /// the forward must listen and say there is no link yet, not sit out the
    /// hold's deadline first (forward-refusal gate F waited about 17 s with
    /// nothing said). The held line is the answer: no link, with its words.
    #[tokio::test(start_paused = true)]
    async fn a_forward_probe_does_not_wait_out_a_hold() {
        let p = scratch_sock("probe-held");
        let mut listener = ControlListener::bind(&p, Access::Owner).unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let mut s = listener.accept().await.unwrap();
            let _ = read_line(&mut s, 1 << 20).await.unwrap();
            s.write_all(b"{\"held\":\"its link is in flight\",\"answer_within_ms\":20000}\n").await.unwrap();
            s.flush().await.unwrap();
            let _ = done_rx.await;
        });
        let started = tokio::time::Instant::now();
        let got = Client::at(&p).forward_probe("box", 8080).await;
        let waited = started.elapsed();
        assert_eq!(got, DaemonReply::Refused(DaemonNo::NoLink("its link is in flight".into())));
        assert!(waited < std::time::Duration::from_secs(1), "the probe waited out the hold: {waited:?}");
        let _ = done_tx.send(());
        srv.await.unwrap();
    }
}
