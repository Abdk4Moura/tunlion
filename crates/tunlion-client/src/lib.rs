//! tunlion-client: the client side of the local control socket.
//!
//! A running `tunlion up` daemon serves a unix-domain socket (0600, under the
//! user's config dir). Sibling processes ask it for things over that socket:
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
//! PLATFORM: the control socket is unix-only. On other platforms every call
//! answers as "no daemon" (the same values the CLI's stubs returned).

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

#[cfg(unix)]
pub use imp::{read_line, try_list_warm_at, try_open_at};

/// How [`Client::try_stream`] ended.
#[cfg(unix)]
pub enum StreamOpen {
    /// The peer acked; the socket now carries the stream.
    Opened(tokio::net::UnixStream, serde_json::Value),
    /// The peer refused, with its reason.
    Refused(PeerRefusal),
    /// No daemon, or it holds no usable link to the peer; the text says which.
    NoPath(String),
}

// --------------------------------------------------------------- unix impl ----
#[cfg(unix)]
mod imp {
    use super::{reuse_disabled, Client, DaemonNo, PeerRefusal, StreamOpen};
    use anyhow::{anyhow, Result};
    use serde_json::{json, Value};
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    /// Read a single newline-terminated line, byte at a time, so we never consume
    /// the raw stream bytes that follow the JSON line. Lines are tiny, so cheap.
    /// The daemon's server (in the CLI) reads requests with this too.
    pub async fn read_line(s: &mut UnixStream, max: usize) -> Result<String> {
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
    pub async fn try_open_at(path: &Path, peer: &str, rport: u16) -> Option<UnixStream> {
        let mut s = UnixStream::connect(path).await.ok()?;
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
        let mut s = UnixStream::connect(path).await.ok()?;
        let mut line = serde_json::to_vec(&json!({ "op": "list-warm" })).ok()?;
        line.push(b'\n');
        s.write_all(&line).await.ok()?;
        s.flush().await.ok()?;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(1), read_final_line(&mut s, 16384))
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
            UnixStream::connect(self.path()).await.is_ok()
        }

        /// Try to DIAL `peer`'s OVERLAY address:`port` through the daemon's L3 plane
        /// (an `expose`d overlay service, which an L2 loopback open cannot reach), and
        /// on a userspace node the only way to reach `<device>:port` at all. The
        /// daemon resolves `peer` to its verified overlay address itself (never client-
        /// asserted). Returns the bridged socket, or `None` if there is no daemon / the
        /// peer is unknown / L3 is down, so the caller can report a clean failure.
        pub async fn try_dial(&self, peer: &str, port: u16) -> Option<UnixStream> {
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
        ) -> std::result::Result<UnixStream, Option<DaemonNo>> {
            if reuse_disabled() {
                return Err(None);
            }
            let mut s = UnixStream::connect(self.path()).await.map_err(|_| None)?;
            let req = json!({ "op": "dial", "peer": peer, "port": port });
            let mut line = serde_json::to_vec(&req).map_err(|_| None)?;
            line.push(b'\n');
            s.write_all(&line).await.map_err(|_| None)?;
            s.flush().await.map_err(|_| None)?;
            let reply = read_line(&mut s, 4096).await.map_err(|_| None)?;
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
        pub async fn try_open(&self, peer: &str, rport: u16) -> Option<UnixStream> {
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
        ) -> std::result::Result<UnixStream, Option<DaemonNo>> {
            if reuse_disabled() {
                return Err(None);
            }
            let mut s = UnixStream::connect(self.path()).await.map_err(|_| None)?;
            let req = json!({ "op": "open", "peer": peer, "rport": rport });
            let mut line = serde_json::to_vec(&req).map_err(|_| None)?;
            line.push(b'\n');
            s.write_all(&line).await.map_err(|_| None)?;
            s.flush().await.map_err(|_| None)?;
            let reply = read_line(&mut s, 4096).await.map_err(|_| None)?;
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
        ) -> std::result::Result<UnixStream, Option<DaemonNo>> {
            if reuse_disabled() {
                return Err(None);
            }
            let mut s = UnixStream::connect(self.path()).await.map_err(|_| None)?;
            let mut req = json!({ "op": "pty", "peer": peer, "session": session, "cols": cols, "rows": rows, "term": term });
            // #927: a named session outlives its client; the bridge detaches it.
            if keep {
                req["keep"] = json!(true);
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
            let reply = read_line(&mut s, 4096).await.map_err(|_| None)?;
            let v: Value = serde_json::from_str(&reply).map_err(|_| None)?;
            if v["ok"].as_bool() == Some(true) {
                return Ok(s);
            }
            Err(Some(DaemonNo::from_reply(&v)))
        }

        pub async fn try_pty(&self, peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str) -> Option<UnixStream> {
            if reuse_disabled() {
                return None;
            }
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let Ok(mut s) = UnixStream::connect(self.path()).await else { return };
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
            let Ok(mut s) = UnixStream::connect(self.path()).await else {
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
            let reply = match tokio::time::timeout(std::time::Duration::from_secs(25), read_line(&mut s, 64 * 1024)).await {
                Ok(Ok(r)) => r,
                _ => return StreamOpen::NoPath("the daemon did not answer".into()),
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
        /// (`{"ok":true,"hostkeys":[...],"user":...}`) on success, or `None` (no
        /// daemon / no warm link / deny / timeout / protocol error) so the caller
        /// falls back to the cold `shell_bootstrap`. The reply is deferred on the
        /// daemon side (it awaits the peer), so we bound our own wait too.
        pub async fn try_bootstrap(&self, peer: &str, ssh_port: u16, account: Option<&str>) -> Option<Value> {
            if reuse_disabled() {
                return None;
            }
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let reply = tokio::time::timeout(std::time::Duration::from_secs(15), read_line(&mut s, 8192))
                .await
                .ok()?
                .ok()?;
            let v: Value = serde_json::from_str(&reply).ok()?;
            // A grant, or the acceptor's refusal relayed whole: both are answers.
            (v["ok"].as_bool() == Some(true) || v["denied"].as_bool() == Some(true)).then_some(v)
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.map_err(|_| no_reply())?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
            let mut line = serde_json::to_vec(&json!({ "op": "access-sync" })).ok()?;
            line.push(b'\n');
            s.write_all(&line).await.ok()?;
            s.flush().await.ok()?;
            // The daemon answers when every link it told has confirmed or is
            // gone (a membership change), so there is no number to wait for.
            let reply = read_line(&mut s, 64 * 1024).await.ok()?;
            serde_json::from_str(&reply).ok()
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
                let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let Some(mut s) = UnixStream::connect(self.path()).await.ok() else {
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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
            let mut s = UnixStream::connect(self.path()).await.ok()?;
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

// --------------------------------------------------------------- stub impl ----
#[cfg(not(unix))]
mod stub {
    use super::{Client, PeerRefusal};
    use serde_json::Value;

    impl Client {
        /// No control socket here, so no daemon can be asked to apply a
        /// revocation now; `None` makes the command say it applies within a few
        /// seconds (the daemon's own store scan) or at the next start.
        pub async fn try_revocation_sync(&self) -> Option<Value> {
            None
        }

        #[allow(dead_code)]
        pub async fn try_access_sync(&self) -> Option<Value> {
            None
        }

        /// No control socket here: the owner's offline budget removes the box.
        pub async fn try_depart(&self) -> Option<Value> {
            None
        }

        /// No control socket here, so no daemon can be asked to reload onto an
        /// updated binary; `update` then prints how to restart it instead.
        pub async fn try_reload(&self) -> Option<Value> {
            None
        }

        /// No warm daemon bridge exists on this platform, so there is no recorded
        /// close reason to ask for.
        pub async fn warm_pty_end_reason(&self, _session: &str) -> Option<crate::WarmPtyEnd> {
            None
        }

        /// No control socket on this platform, so there is never a warm daemon link
        /// to ping. Callers (`ping`, `forward`) treat `None` as "no daemon" and fall
        /// back to a fresh establish. Present so the `via_daemon`-gated call sites
        /// (dead here, since `via_daemon` is always false on non-unix) still compile.
        pub async fn try_ping(&self, _peer: &str) -> Option<Value> {
            None
        }

        /// No control socket here: no daemon to reach another device through.
        pub async fn try_remote_lockdown(&self, _peer: &str, _approval: Option<&serde_json::Value>) -> Option<Value> {
            None
        }

        /// No control socket here: the daemon never answers.
        pub async fn try_ping_verdict(&self, _peer: &str) -> Result<Value, String> {
            Err("no reply".to_string())
        }

        /// No control socket here (#205), so there is no loop to wake; the
        /// daemon's own tick picks up armed.json, exactly as before Wake existed.
        pub async fn try_wake(&self) -> Option<Value> {
            None
        }

        /// No control socket on this platform, so there is no daemon to query for
        /// capability status. Callers treat `None` as "no daemon reply" and degrade
        /// gracefully. Present so the unconditional call sites compile on non-unix.
        pub async fn try_cap_status(&self) -> Option<Value> {
            None
        }

        /// No control socket here, so there is no daemon consent queue to list.
        /// Callers treat `None` as "no daemon reply" and degrade gracefully.
        pub async fn try_list_pending(&self) -> Option<Value> {
            None
        }

        /// There is no control socket on this platform, so there is never a daemon
        /// to reach. Callers use this to decide whether a daemon-mediated path is
        /// available at all, and here it never is.
        pub async fn daemon_present(&self) -> bool {
            false
        }

        /// No control socket here, so whether the daemon answers is unknown, which
        /// is not the same as "it does not": `status` says nothing rather than guess.
        pub async fn daemon_responds(&self, _wait: std::time::Duration) -> Option<bool> {
            None
        }

        /// No control socket here, so a setting cannot be pushed into a running
        /// daemon; the honest answer is "on the next start", which is what a
        /// `live: false` reply says.
        pub async fn try_reconfigure_to(&self, _key: &str, _value: Option<&str>) -> Option<Value> {
            Some(serde_json::json!({ "ok": true, "live": false }))
        }

        pub async fn try_reconfigure_with(
            &self,
            _key: &str,
            _value: Option<&str>,
            _approval: Option<&serde_json::Value>,
        ) -> Option<Value> {
            None
        }

        /// No control socket here, so no daemon can broker a rendezvous. `None`
        /// means the caller finds the peer itself, which is the pre-existing path.
        pub async fn try_fleet_rendezvous(&self, _name: &str) -> Option<String> {
            None
        }

        pub async fn try_list_warm(&self) -> Option<Value> {
            None
        }

        /// No control socket here, so no daemon to probe a forward through.
        pub async fn forward_probe(
            &self,
            _peer: &str,
            _rport: u16,
        ) -> Option<std::result::Result<(), PeerRefusal>> {
            None
        }

        /// No control socket here, so there is no daemon consent queue to approve
        /// against. Callers treat `None` as "no daemon reply" and degrade gracefully.
        ///
        /// The signature must track the `#[cfg(unix)]` one above, including the
        /// bounded-grant arguments, or this target stops compiling the moment a
        /// caller passes them. That is exactly how this drifted: the unix side
        /// gained `allow` and `expires` and this stub did not, so linux was green
        /// and windows failed to build.
        pub async fn try_approve_request(&self, _id: u64, _allow: &str, _expires: Option<u64>) -> Option<Value> {
            None
        }

        /// No control socket here, so there is no daemon consent queue to deny
        /// against. Callers treat `None` as "no daemon reply" and degrade gracefully.
        pub async fn try_deny_request(&self, _id: u64) -> Option<Value> {
            None
        }
    }
}

// ------------------------------------------------------------------ tests ----
#[cfg(all(test, unix))]
mod tests {
    use super::*;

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
    use tokio::net::UnixListener;

    fn scratch_sock(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tlc-{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("c.sock");
        let _ = std::fs::remove_file(&p);
        p
    }

    /// Serve ONE connection: record the request line, answer `reply`.
    async fn one_shot(path: &std::path::Path, reply: &'static str) -> tokio::task::JoinHandle<String> {
        let listener = UnixListener::bind(path).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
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
