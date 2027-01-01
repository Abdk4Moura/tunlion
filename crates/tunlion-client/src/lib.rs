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

/// Why the daemon said no to an open: the PEER's refusal (definitive: the
/// peer answered, a cold retry would only ask again) or the daemon's own words
/// (no warm path, link unresponsive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonNo {
    Peer(PeerRefusal),
    Daemon(String),
}

impl DaemonNo {
    /// A daemon's `{"ok":false,"err":..,"code":..}` reply. The peer's refusals
    /// are the replies whose `err` is `refused: <words>`.
    pub(crate) fn from_reply(v: &serde_json::Value) -> DaemonNo {
        let err = v["err"].as_str().unwrap_or("rejected");
        match err.strip_prefix("refused:") {
            Some(words) => DaemonNo::Peer(PeerRefusal::with_parts(words.trim(), v)),
            None => DaemonNo::Daemon(err.to_string()),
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
}

impl Client {
    /// A client for the socket at `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Client { sock: SocketPath::Fixed(path.into()) }
    }

    /// A client that asks `resolve` for the socket path at every connect.
    pub fn resolving(resolve: fn() -> PathBuf) -> Self {
        Client { sock: SocketPath::Resolve(resolve) }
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
/// the deadline it stated.
pub const HELD_NO_ANSWER: &str =
    "the daemon held the request for a link to that device and gave no answer by the time it said it would";

/// How reading past `held` lines ended without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldEnd {
    /// The socket closed or carried something unreadable.
    Closed,
    /// No answer by the stated deadline and [`HELD_ANSWER_SLACK`]
    /// ([`HELD_NO_ANSWER`]).
    NoAnswer,
}

/// How [`Client::try_stream`] ended.
pub enum StreamOpen {
    /// The peer acked; the socket now carries the stream.
    Opened(ControlStream, serde_json::Value),
    /// The peer refused, with its reason.
    Refused(PeerRefusal),
    /// No daemon, or it holds no usable link to the peer; the text says which.
    NoPath(String),
}

// -------------------------------------------------------------------- impl ----
mod imp {
    use super::{reuse_disabled, Client, DaemonNo, PeerRefusal, StreamOpen};
    use anyhow::{anyhow, Result};
    use serde_json::{json, Value};
    use std::path::Path;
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
    /// [`crate::HELD_ANSWER_SLACK`], never a clock of its own; a hold on the
    /// peer's own link build states none, and the build's end answers it.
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
                None => next.await.map_err(|_| crate::HeldEnd::Closed)?,
            };
        }
        Ok(line)
    }

    /// The deadline a `held` line states, from when it was read. Pure.
    fn held_answer_within(line: &str) -> Option<std::time::Duration> {
        serde_json::from_str::<Value>(line).ok()?["answer_within_ms"].as_u64().map(std::time::Duration::from_millis)
    }

    /// The daemon's "no" for a request it held and never answered
    /// ([`read_past_held`]): a plain sentence, or None when the socket closed.
    fn held_no(end: crate::HeldEnd) -> Option<DaemonNo> {
        (end == crate::HeldEnd::NoAnswer).then(|| DaemonNo::Daemon(crate::HELD_NO_ANSWER.to_string()))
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

    /// `try_open` against an explicit socket path (the live path comes from
    /// `control_sock_path()`; tests pass a hermetic path with no global env).
    pub async fn try_open_at(path: &Path, peer: &str, rport: u16) -> Option<ControlStream> {
        let mut s = ControlStream::connect(path).await.ok()?;
        let req = json!({ "op": "open", "peer": peer, "rport": rport });
        let mut line = serde_json::to_vec(&req).ok()?;
        line.push(b'\n');
        s.write_all(&line).await.ok()?;
        s.flush().await.ok()?;
        let reply = read_line(&mut s, 4096).await.ok()?;
        let v: Value = serde_json::from_str(&reply).ok()?;
        if v["ok"].as_bool() == Some(true) {
            Some(s)
        } else {
            None
        }
    }

    /// `try_list_warm` against an explicit socket path for hermetic tests.
    pub async fn try_list_warm_at(path: &Path) -> Option<Value> {
        let mut s = ControlStream::connect(path).await.ok()?;
        let mut line = serde_json::to_vec(&json!({ "op": "list-warm" })).ok()?;
        line.push(b'\n');
        s.write_all(&line).await.ok()?;
        s.flush().await.ok()?;
        // The reply carries the daemon's answers about the access store
        // (device records included) beside the links: bounded, not small.
        let reply = tokio::time::timeout(std::time::Duration::from_secs(1), read_final_line(&mut s, 4 << 20))
            .await.ok()?.ok()?;
        let v: Value = serde_json::from_str(&reply).ok()?;
        (v["ok"].as_bool() == Some(true)).then_some(v)
    }

    enum BrokerReply {
        Secret(String),
        NoDaemon,
        /// The daemon is serving but currently holds no verified link to the
        /// named sibling. Transient; worth one bounded wait.
        NoVerifiedLink,
        /// Any other refusal: never retried.
        Refused,
    }

    impl Client {
        /// Cheap probe: is a local `up` daemon listening on the control socket? Lets
        /// callers (e.g. `forward`) tell "ride the warm link" from "cold-establish as
        /// a new identity" UP FRONT, so they can report the right ready-state and not
        /// surprise the user with a second presence on the peer. A bare connect the
        /// daemon accepts then drops on our disconnect (harmless: its reader just sees
        /// EOF). Honors the warm-reuse opt-out.
        pub async fn daemon_present(&self) -> bool {
            if reuse_disabled() {
                return false;
            }
            ControlStream::connect(&self.path()).await.is_ok()
        }

        /// Try to DIAL `peer`'s OVERLAY address:`port` through the daemon's L3 plane
        /// (an `expose`d overlay service, which an L2 loopback open cannot reach), and
        /// on a userspace node the only way to reach `<device>:port` at all. The
        /// daemon resolves `peer` to its verified overlay address itself (never client-
        /// asserted). Returns the bridged socket, or `None` if there is no daemon / the
        /// peer is unknown / L3 is down, so the caller can report a clean failure.
        pub async fn try_dial(&self, peer: &str, port: u16) -> Option<ControlStream> {
            self.try_dial_reason(peer, port).await.ok()
        }

        /// Like `try_dial`, but reports WHY the daemon said no: `Err(Some(reason))`
        /// is the daemon's answer (unknown peer, the dial refused or timed out),
        /// `Err(None)` means there was no daemon to ask. The proxy needs the
        /// difference to pick the right SOCKS reply instead of hanging.
        pub async fn try_dial_reason(
            &self,
            peer: &str,
            port: u16,
        ) -> std::result::Result<ControlStream, Option<DaemonNo>> {
            if reuse_disabled() {
                return Err(None);
            }
            let mut s = ControlStream::connect(&self.path()).await.map_err(|_| None)?;
            let req = json!({ "op": "dial", "peer": peer, "port": port });
            let mut line = serde_json::to_vec(&req).map_err(|_| None)?;
            line.push(b'\n');
            s.write_all(&line).await.map_err(|_| None)?;
            s.flush().await.map_err(|_| None)?;
            let first = read_line(&mut s, 4096).await.map_err(|_| None)?;
            let reply = read_past_held(&mut s, first, 4096).await.map_err(held_no)?;
            let v: Value = serde_json::from_str(&reply).map_err(|_| None)?;
            if v["ok"].as_bool() == Some(true) {
                return Ok(s);
            }
            Err(Some(DaemonNo::from_reply(&v)))
        }

        /// Try to open an L2 stream to `peer:rport` THROUGH a local daemon's warm
        /// link. Returns the connected socket (positioned for raw bytes) on success,
        /// or `None` if there is no daemon, no warm link, or any protocol error, so
        /// the caller falls back to a fresh establish. Never errors: a miss is `None`.
        pub async fn try_open(&self, peer: &str, rport: u16) -> Option<ControlStream> {
            if reuse_disabled() {
                return None;
            }
            try_open_at(&self.path(), peer, rport).await
        }


        /// Like `try_open`, but reports WHY the daemon said no, as `try_pty_reason`
        /// does: `Err(Some("refused: ..."))` is the PEER's answer and definitive.
        pub async fn try_open_reason(
            &self,
            peer: &str,
            rport: u16,
        ) -> std::result::Result<ControlStream, Option<DaemonNo>> {
            if reuse_disabled() {
                return Err(None);
            }
            let mut s = ControlStream::connect(&self.path()).await.map_err(|_| None)?;
            let req = json!({ "op": "open", "peer": peer, "rport": rport });
            let mut line = serde_json::to_vec(&req).map_err(|_| None)?;
            line.push(b'\n');
            s.write_all(&line).await.map_err(|_| None)?;
            s.flush().await.map_err(|_| None)?;
            let first = read_line(&mut s, 4096).await.map_err(|_| None)?;
            let reply = read_past_held(&mut s, first, 4096).await.map_err(held_no)?;
            let v: Value = serde_json::from_str(&reply).map_err(|_| None)?;
            if v["ok"].as_bool() == Some(true) {
                return Ok(s);
            }
            Err(Some(DaemonNo::from_reply(&v)))
        }

        /// One probe open of `peer`:`rport` through the daemon's warm link, closed
        /// at once. `Some(Ok)` = the peer accepted, `Some(Err(reason))` = the peer
        /// refused, `None` = no warm path to ask through (unknown).
        pub async fn forward_probe(&self, peer: &str, rport: u16) -> Option<std::result::Result<(), PeerRefusal>> {
            match self.try_open_reason(peer, rport).await {
                Ok(_sock) => Some(Ok(())), // dropping it closes the bridged stream
                Err(Some(DaemonNo::Peer(r))) => Some(Err(r)),
                Err(_) => None,
            }
        }

        /// Try to open a PTY shell on `peer` THROUGH a local daemon's warm link.
        /// On success returns the socket bridging this process's stdio to the warm
        /// PTY stream; `None` (no daemon / no warm link) means fall back to a fresh
        /// establish. `session` keys the peer's persistent PTY for reattach.
        /// `cmd` is non-empty for one-shot exec (mirrors the cold pty-open cmd field).
        /// Like `try_pty`, but reports WHY the daemon said no.
        ///
        /// `Err(None)` = no daemon / reuse disabled / malformed reply, i.e. "no warm
        /// path, go cold". `Err(Some(reason))` = the daemon answered. A reason
        /// beginning `refused:` is DEFINITIVE and the caller must not retry cold: the
        /// peer has already answered, and a cold retry only converts a clear refusal
        /// into a connect timeout.
        ///
        /// `ask`, when given, is carried as the request's `ask` field.
        pub async fn try_pty_reason(
            &self,
            peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str, keep: bool,
            ask: Option<Value>,
            account: Option<&str>,
            resume_from: Option<u64>,
        ) -> std::result::Result<ControlStream, Option<DaemonNo>> {
            if reuse_disabled() {
                return Err(None);
            }
            let mut s = ControlStream::connect(&self.path()).await.map_err(|_| None)?;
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
            let mut line = serde_json::to_vec(&req).map_err(|_| None)?;
            line.push(b'\n');
            s.write_all(&line).await.map_err(|_| None)?;
            s.flush().await.map_err(|_| None)?;
            let first = read_line(&mut s, 4096).await.map_err(|_| None)?;
            let reply = read_past_held(&mut s, first, 4096).await.map_err(held_no)?;
            let v: Value = serde_json::from_str(&reply).map_err(|_| None)?;
            if v["ok"].as_bool() == Some(true) {
                return Ok(s);
            }
            Err(Some(DaemonNo::from_reply(&v)))
        }

        pub async fn try_pty(&self, peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str) -> Option<ControlStream> {
            if reuse_disabled() {
                return None;
            }
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut req = json!({ "op": "pty", "peer": peer, "session": session, "cols": cols, "rows": rows, "term": term });
            if !cmd.is_empty() {
                req["cmd"] = json!(cmd);
            }
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = read_line(&mut s, 4096).await.ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(s)
        }

        /// The scoped reason a finished warm PTY bridge recorded, if any. The
        /// daemon stores it around the bridge's socket close, so poll briefly;
        /// silence is a clean end, not an error.
        pub async fn warm_pty_end_reason(&self, session: &str) -> Option<crate::WarmPtyEnd> {
            for attempt in 0..6 {
                if let Some(reason) = self.warm_pty_end_reason_once(session).await {
                    return Some(reason);
                }
                if attempt < 5 {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
            None
        }

        async fn warm_pty_end_reason_once(&self, session: &str) -> Option<crate::WarmPtyEnd> {
            if reuse_disabled() {
                return None;
            }
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut line = serde_json::to_vec(&json!({ "op": "warm-pty-reason", "session": session })).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(1), read_final_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            crate::parse_warm_pty_end(&v)
        }

        /// Relay a window-size change to an already-open warm PTY (by `session`),
        /// over a fresh short control connection. Best-effort and fire-and-forget.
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
        /// (`open` is the open frame without its `sid`), and hand it over. The
        /// answer is how the stream ended up: no daemon or no link (`NoPath`, the
        /// caller may use another way if the peer has one), the peer's refusal
        /// (`Refused`, final), or the stream with the peer's ack. After `Opened`,
        /// send ONE line back (`{}` or `{"control": {...}}`, a frame the daemon
        /// sends now the ack is in), then the socket carries the stream's raw
        /// bytes both ways.
        pub async fn try_stream(&self, peer: &str, open: &Value) -> StreamOpen {
            if reuse_disabled() {
                return StreamOpen::NoPath("the daemon is not used (TUNLION_NO_REUSE)".into());
            }
            let Ok(mut s) = ControlStream::connect(&self.path()).await else {
                return StreamOpen::NoPath("no daemon answers here".into());
            };
            let req = json!({ "op": "stream", "peer": peer, "open": open });
            let Ok(mut line) = serde_json::to_vec(&req) else {
                return StreamOpen::NoPath("the request could not be written".into());
            };
            line.push(b'\n');
            if s.write_all(&line).await.is_err() || s.flush().await.is_err() {
                return StreamOpen::NoPath("the daemon closed the socket".into());
            }
            let first = match tokio::time::timeout(std::time::Duration::from_secs(25), read_line(&mut s, 64 * 1024)).await {
                Ok(Ok(r)) => r,
                _ => return StreamOpen::NoPath("the daemon did not answer".into()),
            };
            // Held for a link in flight: the answer follows within its bound.
            let reply = match read_past_held(&mut s, first, 64 * 1024).await {
                Ok(r) => r,
                Err(crate::HeldEnd::NoAnswer) => return StreamOpen::NoPath(crate::HELD_NO_ANSWER.into()),
                Err(crate::HeldEnd::Closed) => return StreamOpen::NoPath("the daemon did not answer".into()),
            };
            let Ok(v) = serde_json::from_str::<Value>(&reply) else {
                return StreamOpen::NoPath("the daemon's answer was not understood".into());
            };
            if v["ok"].as_bool() == Some(true) {
                return StreamOpen::Opened(s, v["ack"].clone());
            }
            let err = v["err"].as_str().unwrap_or("refused").to_string();
            match err.strip_prefix("refused: ") {
                Some(reason) => StreamOpen::Refused(crate::PeerRefusal::with_parts(reason, &v)),
                None => StreamOpen::NoPath(err),
            }
        }

        /// Run the ssh `shell-bootstrap` THROUGH a local daemon's warm link: the
        /// daemon asks `peer` for its ssh host keys over its existing link (no cold
        /// establish) and relays the peer's verdict. Returns the ack JSON
        /// (`{"ok":true,"hostkeys":[...],"user":...}`) on success, the peer's
        /// relayed refusal (`denied`), the daemon's own no (`{"ok":false,"err":..}`,
        /// [`crate::HELD_NO_ANSWER`] when it held the request and never
        /// answered), or `None` (no daemon, a closed socket, a protocol error).
        /// The reply is deferred on the daemon side (it awaits the peer), so we
        /// bound our own wait too.
        pub async fn try_bootstrap(&self, peer: &str, ssh_port: u16, account: Option<&str>) -> Option<Value> {
            if reuse_disabled() {
                return None;
            }
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut req = json!({ "op": "bootstrap", "peer": peer, "ssh_port": ssh_port });
            if let Some(account) = account {
                req["as"] = json!(account);
            }
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            // Bound the wait: the daemon relays the peer's ack, which can take a beat,
            // but a hung/denying peer must not stall ssh. On timeout, fall back to cold.
            // A `held` line means the daemon waits on a link in flight; its
            // answer follows within that link's bound (as for exec).
            let first = tokio::time::timeout(std::time::Duration::from_secs(15), read_line(&mut s, 8192))
                .await
                .ok()?
                .ok()?;
            let reply = match read_past_held(&mut s, first, 8192).await {
                Ok(r) => r,
                // The daemon said nothing after holding it: its answer is
                // that sentence (a member has no other path to ask).
                Err(crate::HeldEnd::NoAnswer) => return Some(json!({ "ok": false, "err": crate::HELD_NO_ANSWER })),
                Err(crate::HeldEnd::Closed) => return None,
            };
            let v: Value = serde_json::from_str(&reply).ok()?;
            // A grant, the acceptor's refusal relayed whole, or the daemon's
            // own "no" (`err`, a miss the caller reads): the daemon's answer.
            (v["ok"].as_bool() == Some(true) || v["denied"].as_bool() == Some(true) || v["err"].is_string()).then_some(v)
        }

        /// Ask a local daemon what its warm link to `peer` looks like (for
        /// `tunlion ping`): returns the facts JSON (`{"ok":true,"warm":true,"route":…,
        /// "remote_addr":…,"rtt_ms":…,"direct":…,"verified":…}`) when the daemon holds
        /// a live link, or `None` (no daemon / no warm link) so the caller falls back
        /// to a cold establish-probe. Bounded so a wedged daemon can't hang ping.
        /// Ask the daemon to get a lockdown-off challenge from the owner's own
        /// device `peer` (no `approval`), or to send it the owner's approval. The
        /// daemon's reply as it stands (`ok`, the peer's `refused`, or `err`), or
        /// `None` when the daemon did not answer.
        pub async fn try_remote_lockdown(&self, peer: &str, approval: Option<&Value>) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "remote-lockdown", "peer": peer, "approval": approval });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(8), read_line(&mut s, 8192))
                .await
                .ok()?
                .ok()?;
            serde_json::from_str(&reply).ok()
        }

        pub async fn try_ping(&self, peer: &str) -> Option<Value> {
            if reuse_disabled() {
                return None;
            }
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "ping", "peer": peer });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// [`try_ping`] with the daemon's reason when it did not answer yes:
        /// `Err("no warm link")` when it holds no link to `peer`'s daemon (a link
        /// to one of its command processes may still be there), `Err("warm link
        /// did not answer")` when that daemon link stayed silent, and `Err("no
        /// reply")` when the daemon itself did not answer. Bounded like try_ping.
        pub async fn try_ping_verdict(&self, peer: &str) -> Result<Value, String> {
            let no_reply = || "no reply".to_string();
            let mut s = ControlStream::connect(&self.path()).await.map_err(|_| no_reply())?;
            let req = json!({ "op": "ping", "peer": peer });
            let mut line = serde_json::to_vec(&req).map_err(|_| no_reply())?;
            line.push(b'\n');
            s.write_all(&line).await.map_err(|_| no_reply())?;
            s.flush().await.map_err(|_| no_reply())?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .map_err(|_| no_reply())?
                .map_err(|_| no_reply())?;
            let v: Value = serde_json::from_str(&reply).map_err(|_| no_reply())?;
            if v["ok"].as_bool() == Some(true) {
                Ok(v)
            } else {
                Err(v["err"].as_str().map_or_else(no_reply, str::to_string))
            }
        }

        /// Tell a running `up` daemon that setting `key` changed, so it re-reads its
        /// prefs and applies the change to its live state (the `tunlion set` live
        /// path). Returns the daemon's reply (`{"ok":true,"live":<bool>}`) or `None`
        /// when there is no daemon / it did not answer, so the caller can fall back to
        /// the "takes effect on next up" message. Bounded so a wedged daemon can't
        /// hang `tunlion set`. `value` is carried for a change the daemon acts on
        /// as sent (`lockdown`: it ends every served session before it answers).
        pub async fn try_reconfigure_to(&self, key: &str, value: Option<&str>) -> Option<Value> {
            self.try_reconfigure_with(key, value, None).await
        }

        /// [`try_reconfigure_to`] with the owner's approval for turning lockdown
        /// off.
        pub async fn try_reconfigure_with(&self, key: &str, value: Option<&str>, approval: Option<&Value>) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "reconfigure", "key": key, "value": value, "approval": approval });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        // Arm the local daemon for enrollment: tell it an auth key is outstanding.
        // key_id = enroll_pub hex for dedup, expiry = absolute unix seconds.
        //
        // REMOVED (#205/#211): arming no longer goes through IPC at all. The mint
        // writes armed.json directly and the daemon's per-tick arm-gate reads it,
        // so this function (and the Arm ReqKind, and the ArmOutcome enum) are gone.
        // The #211 ready-banner work (serve_at's ready oneshot) stays: that is
        // about the banner meaning "serving", not about arming.

        /// Ask the running daemon to re-read `expose.json` and reconcile its overlay
        /// listeners (used by `tunlion expose`/`unexpose`). Returns the daemon reply
        /// (`{"ok":true,"live":<bool>,"count":<n>}`) or `None` if no daemon answered.
        pub async fn try_reload_expose(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "reload-expose" });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Ask the running daemon for its LIVE L3 state. Returns the `l3` object
        /// (`{"state":"ready|starting|down","mode":"kernel|userspace|none",
        /// "reason":...}`) or `None` when no daemon answered, so the caller falls
        /// back to the daemon's state file rather than inventing "ready".
        pub async fn try_l3_state(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut line = serde_json::to_vec(&json!({ "op": "l3-state" })).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_millis(1500), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then(|| v["l3"].clone())
        }

        /// Wake the running daemon so it re-runs its arm gate immediately (see
        /// ReqKind::Wake). Fire-and-forget in spirit: a short timeout, and `None`
        /// when no daemon answered, which only means the next tick does the work.
        pub async fn try_wake(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut line = serde_json::to_vec(&json!({ "op": "wake" })).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_millis(1500), read_line(&mut s, 256))
                .await
                .ok()?
                .ok()?;
            serde_json::from_str(&reply).ok()
        }

        /// Tell the running daemon the device store changed by a forget or a
        /// revoke, and wait for it to apply that: re-read the store, close every
        /// link the change ends, drop the forgotten channels. Replies
        /// `{"ok":true,"closed":<n>}` once done; `None` when no daemon answered.
        /// The daemon would notice the change on its own within a few seconds;
        /// asking is what lets the command say "in effect now" and mean it.
        /// Ask the running daemon of an ephemeral device to tell its owner it is
        /// leaving (ReqKind::Depart). Replies `{"ok":true,"told":<n>}`; `None`
        /// when no daemon answered.
        pub async fn try_depart(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut line = serde_json::to_vec(&json!({ "op": "depart" })).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(10), read_line(&mut s, 1024))
                .await
                .ok()?
                .ok()?;
            serde_json::from_str(&reply).ok()
        }

        pub async fn try_revocation_sync(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut line = serde_json::to_vec(&json!({ "op": "revocation-sync" })).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(5), read_line(&mut s, 1024))
                .await
                .ok()?
                .ok()?;
            serde_json::from_str(&reply).ok()
        }

        #[allow(dead_code)]
        pub async fn try_access_sync(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let mut line = serde_json::to_vec(&json!({ "op": "access-sync" })).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            // The daemon answers when every link it told has confirmed or is
            // gone (a membership change), so there is no number to wait for.
            let reply = read_line(&mut s, 64 * 1024).await.ok()?;
            serde_json::from_str(&reply).ok()
        }

        /// The same `access-sync`, for a writer that is not done yet: the
        /// daemon starts the members' fanout when the request arrives, so this
        /// returns once the request is written, without waiting for the
        /// members' confirmations (the daemon's reply to a closed socket is
        /// dropped). `false` when no daemon took the request.
        pub async fn notify_access_sync(&self) -> bool {
            let Ok(mut s) = ControlStream::connect(&self.path()).await else { return false };
            let Ok(mut line) = serde_json::to_vec(&json!({ "op": "access-sync" })) else { return false };
            line.push(b'\n');
            s.write_all(&line).await.is_ok() && s.flush().await.is_ok()
        }

        /// Ask a running `up` daemon to RELOAD onto a freshly `tunlion update`d binary
        /// with no manual restart and no sudo. The daemon gracefully shuts down (the
        /// same path a `systemctl restart` / SIGTERM takes, which cleanly closes the
        /// QUIC links so peers re-establish and L3 recovers) and its supervisor
        /// (systemd `Restart=always`) starts it again on the new binary with fresh
        /// AmbientCapabilities. Reply `{"ok":true,"reloading":true}` when it will do
        /// so, `{"ok":true,"reloading":false,...}` when it is NOT under a supervisor
        /// (exiting would leave it down, so it declines), or `None` if no daemon answered.
        pub async fn try_reload(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "reload" });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Ask the daemon to mount a remote directory via sshfs. The daemon spawns
        /// sshfs, tracks the mount, and monitors its health centrally. Returns the
        /// daemon's reply (`{"ok":true}`) or `None` if no daemon answered, so the
        /// caller can fall back to a direct sshfs spawn.
        pub async fn try_mount(&self, peer: &str, remote: &str, local: &str, read_only: bool, auto_restore: bool, port: u16) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "mount", "peer": peer, "remote": remote, "local": local, "read_only": read_only, "auto_restore": auto_restore, "port": port });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(15), read_line(&mut s, 8192))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Ask the daemon to unmount a tunlion mount point. Returns the daemon's
        /// reply (`{"ok":true}`) or `None` if no daemon answered.
        pub async fn try_unmount(&self, target: &str) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "unmount", "target": target });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(15), read_line(&mut s, 8192))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Ask the daemon to list all tracked mounts and their health. Returns the
        /// daemon's reply (`{"ok":true,"mounts":[...]}`) or `None` if no daemon.
        pub async fn try_list_mounts(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "list-mounts" });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 16384))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Ask the daemon to check health of a specific mount. Returns the daemon's
        /// reply (`{"ok":true,"status":"healthy"}`) or `None` if no daemon.
        pub async fn try_mount_health(&self, target: &str) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "mount-health", "target": target });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Does the daemon ANSWER on its control socket within `wait`? A live pid
        /// is not an answer: a SIGSTOPped daemon keeps its pid (and the kernel even
        /// accepts the connect into the listen backlog), and `status` reported it
        /// "up". `Some(false)` covers both a missing socket and a silent one.
        pub async fn daemon_responds(&self, wait: std::time::Duration) -> Option<bool> {
            let probe = async {
                let mut s = ControlStream::connect(&self.path()).await.ok()?;
                let mut line = serde_json::to_vec(&json!({ "op": "cap-status" })).ok()?;
                line.push(b'\n');
                s.write_all(&line).await.ok()?;
                s.flush().await.ok()?;
                let reply = read_line(&mut s, 4096).await.ok()?;
                // Any well-formed reply is an answer, even a refusal.
                serde_json::from_str::<Value>(&reply).ok().map(|_| true)
            };
            Some(matches!(tokio::time::timeout(wait, probe).await, Ok(Some(true))))
        }

        /// Ask the daemon for its live capability shadow counters (synchronous).
        /// Returns the daemon's reply (`{"ok":true,"counts":{...}}`) or `None` if
        /// no daemon answered. A fresh process has zero counters; only the running
        /// daemon (`tunlion up`) accumulates them across live opens.
        pub async fn try_cap_status(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "cap-status" });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Ask the daemon for the list of pending consent requests.
        pub async fn try_list_pending(&self) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "list-pending" });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 8192))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Snapshot warm links already held by the daemon. This never establishes a
        /// link or probes a peer; a missing daemon simply returns None.
        pub async fn try_list_warm(&self) -> Option<Value> {
            try_list_warm_at(&self.path()).await
        }


        /// Ask our daemon to broker a private rendezvous with a fleet sibling.
        ///
        /// Returns the one-time secret both ends will meet on. `None` when there is
        /// no daemon, or it holds no verified link to that peer, in which case the
        /// caller falls back to finding the peer itself.
        ///
        /// A daemon that answers "no verified link" is reporting a link it had and
        /// lost (a transport can die after the daemon's last health scan) rather
        /// than a peer that was never known. Wait a bounded window for the warm
        /// re-dial to restore that verified link, then give the same answer. Every
        /// attempt still requires the daemon's live verified link: this retries the
        /// request, never the authentication.
        pub async fn try_fleet_rendezvous(&self, name: &str) -> Option<String> {
            const RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(12);
            const RETRY_STEP: std::time::Duration = std::time::Duration::from_millis(500);
            let deadline = tokio::time::Instant::now() + RETRY_WINDOW;
            loop {
                match self.fleet_rendezvous_once(name).await {
                    BrokerReply::Secret(secret) => return Some(secret),
                    BrokerReply::NoDaemon => return None,
                    BrokerReply::NoVerifiedLink if tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(RETRY_STEP).await;
                    }
                    BrokerReply::NoVerifiedLink => return None,
                    BrokerReply::Refused => return None,
                }
            }
        }


        async fn fleet_rendezvous_once(&self, name: &str) -> BrokerReply {
            let Some(mut s) = ControlStream::connect(&self.path()).await.ok() else {
                return BrokerReply::NoDaemon;
            };
            let req = json!({ "op": "fleet-rendezvous", "name": name });
            let Ok(mut line) = serde_json::to_vec(&req) else {
                return BrokerReply::Refused;
            };
            line.push(b'\n');
            if s.write_all(&line).await.is_err() || s.flush().await.is_err() {
                return BrokerReply::Refused;
            }
            let Ok(Ok(reply)) =
                tokio::time::timeout(std::time::Duration::from_secs(5), read_line(&mut s, 4096)).await
            else {
                return BrokerReply::Refused;
            };
            let Ok(v) = serde_json::from_str::<Value>(&reply) else {
                return BrokerReply::Refused;
            };
            if v["ok"].as_bool() == Some(true) {
                return match v["secret"].as_str() {
                    Some(secret) if !secret.is_empty() => BrokerReply::Secret(secret.to_string()),
                    _ => BrokerReply::Refused,
                };
            }
            let no_link = v["err"]
                .as_str()
                .is_some_and(|e| e.starts_with("no verified link"));
            if no_link {
                BrokerReply::NoVerifiedLink
            } else {
                BrokerReply::Refused
            }
        }

        /// Ask the daemon to approve a pending request by id.
        pub async fn try_approve_request(&self, id: u64, allow: &str, expires: Option<u64>) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = match expires {
                Some(e) => json!({ "op": "approve-request", "id": id, "allow": allow, "expires": e }),
                None => json!({ "op": "approve-request", "id": id, "allow": allow, "never": true }),
            };
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }

        /// Ask the daemon to deny a pending request by id.
        pub async fn try_deny_request(&self, id: u64) -> Option<Value> {
            let mut s = ControlStream::connect(&self.path()).await.ok()?;
            let req = json!({ "op": "deny-request", "id": id });
            let mut line = serde_json::to_vec(&req).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            let reply = tokio::time::timeout(std::time::Duration::from_secs(4), read_line(&mut s, 4096))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            (v["ok"].as_bool() == Some(true)).then_some(v)
        }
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
        assert_eq!(read_past_held(&mut client, r#"{"held":"x"}"#.to_string(), 4096).await, Err(HeldEnd::Closed));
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

    /// No socket: every call is a clean "no daemon", never an error or hang.
    #[tokio::test]
    async fn no_daemon_is_none() {
        let c = Client::at(scratch_sock("none"));
        assert!(c.try_cap_status().await.is_none());
        assert!(c.try_list_pending().await.is_none());
        assert!(c.try_fleet_rendezvous("x").await.is_none());
        assert_eq!(c.try_ping_verdict("x").await.unwrap_err(), "no reply");
        assert_eq!(c.daemon_responds(std::time::Duration::from_millis(200)).await, Some(false));
    }

    /// The request line is the wire contract with the daemon's parser: pin
    /// the fields a few ops send.
    #[tokio::test]
    async fn request_lines_are_pinned() {
        let p = scratch_sock("ping");
        let srv = one_shot(&p, "{\"ok\":true,\"warm\":true}\n").await;
        let v = Client::at(&p).try_ping_verdict("box").await.unwrap();
        assert_eq!(v["warm"], Value::Bool(true));
        assert_eq!(parsed(srv.await.unwrap()), json!({"op": "ping", "peer": "box"}));

        let p = scratch_sock("approve");
        let srv = one_shot(&p, "{\"ok\":true}\n").await;
        assert!(Client::at(&p).try_approve_request(7, "shell", None).await.is_some());
        assert_eq!(
            parsed(srv.await.unwrap()),
            json!({"op": "approve-request", "id": 7, "allow": "shell", "never": true})
        );

        let p = scratch_sock("reconf");
        let srv = one_shot(&p, "{\"ok\":false,\"err\":\"no\"}\n").await;
        assert!(Client::at(&p).try_reconfigure_to("lockdown", Some("on")).await.is_none());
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
        assert!(sent, "a listening daemon took the request");
        assert_eq!(parsed(seen_rx.await.unwrap()), json!({"op": "access-sync"}));
        let _ = done_tx.send(());
        srv.await.unwrap();
        assert!(!Client::at(scratch_sock("notify-none")).notify_access_sync().await, "no daemon: false");
    }

    /// A refusal carries the daemon's reason through; `refused:` is the
    /// peer's definitive answer for a forward probe.
    #[tokio::test]
    async fn refusals_carry_the_reason() {
        let p = scratch_sock("refuse");
        let srv = one_shot(&p, "{\"ok\":false,\"err\":\"refused: not allowed\"}\n").await;
        let r = Client::at(&p).forward_probe("box", 22).await;
        assert_eq!(r, Some(Err(PeerRefusal::plain("not allowed"))));
        assert_eq!(parsed(srv.await.unwrap()), json!({"op": "open", "peer": "box", "rport": 22}));
    }
}
