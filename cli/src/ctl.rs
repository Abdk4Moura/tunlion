// Local control socket: warm-link reuse between sibling tunlion processes.
//
// WHY: a one-shot `tunlion ssh`/`netcat`/`forward` normally establishes a FRESH
// link to the peer (signaling + presence + the direct-QUIC race, ~1s). But if a
// local `tunlion up` daemon already holds an established link to that peer, the
// new session can ride THAT link instead, skipping establishment. The daemon
// exposes a unix-domain socket; a sibling process connects, names a peer and a
// remote port, and on success the socket becomes a raw byte pipe for one L2
// stream the daemon opens over its warm link.
//
// PLATFORM: this rides a unix-domain socket, so it is a UNIX-ONLY feature. On
// other platforms (Windows) the control socket is absent and every command falls
// back to a fresh establish; `Req` is an uninhabited type so the daemon loop and
// the netcat/forward fast paths compile unchanged.
//
// The wire protocol is one request line and one reply line, then raw bytes:
//   client -> daemon:  {"op":"open","peer":"<name>","rport":<u16>}\n
//   daemon -> client:  {"ok":true}\n            (then both sides pipe raw bytes)
//                  or:  {"ok":false,"err":"..."}\n  (daemon closes; client falls back)
//
// ONE op is different after that `ok`: `exec` carries a one-shot command and
// speaks the binary stdin/stdout/stderr/exit framing in
// `filament_peerloop::exec_frame` instead of raw bytes, so its streams and
// status stay separate and exact. Its `no warm path` refusal is the only one
// that makes the client cold-establish; a `refused:`/`failed:` answer after the
// open was sent is final.
//
// SECURITY: the socket is created 0600 under the user's config dir, so only the
// user who runs the daemon can talk to it. That is the same authority boundary as
// the daemon itself (it already acts on behalf of the local user); a peer is only
// reachable if it was paired AND its acceptor grants L2, exactly as for a cold
// `tunlion ssh`. The remote side is UNCHANGED and re-verifies trust per link.

use std::path::PathBuf;

/// `{config_dir}/control.sock`, honoring TUNLION_CONFIG_DIR (hermetic tests),
/// else `~/.config/tunlion`. Mirrors `devices_path()` / `pidfile()`. Portable
/// (just path math); only used on unix where the socket is actually bound.
///
/// When that path is too long for a unix socket (a deep HOME or
/// TUNLION_CONFIG_DIR), a short per-user directory is used instead; see
/// `platform::control_socket_path`. Daemon and clients both resolve it here.
pub fn control_sock_path() -> PathBuf {
    crate::platform::control_socket_path(
        &crate::platform::Paths::config_path("control.sock"),
        &crate::platform::Paths::config_dir(),
    )
}

/// True if the warm-reuse fast path is disabled by the operator. An escape hatch
/// so a user can force every session back onto a fresh establish for debugging.
pub fn reuse_disabled() -> bool {
    std::env::var("TUNLION_NO_WARM_REUSE").map(|v| v == "1").unwrap_or(false)
}

// The request/reply TYPES moved to the peer-loop crate (issue #465); the socket
// server and every handler body stay here. Re-exported so every existing caller
// (`crate::ctl::Req`, `crate::ctl::ReqKind`, `crate::ctl::send_reply`) resolves
// to the same items it did before the move.
pub use filament_peerloop::control::{Req, ReqKind};
#[cfg(unix)]
pub use filament_peerloop::control::send_reply;

/// How a finished warm PTY bridge ended, as the daemon recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmPtyEnd {
    /// The peer closed the stream on a live link: the shell exited. The client
    /// is done and must not reattach.
    Exited,
    /// The peer's scoped close reason (a revoke, an expiry).
    Reason(String),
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
    v["reason"].as_str().map(|r| WarmPtyEnd::Reason(r.to_string()))
}

#[cfg(unix)]
#[allow(unused_imports)]
pub use imp::{
    daemon_present, daemon_responds, forward_probe, serve_at, try_access_sync,
    try_approve_request, try_bootstrap, try_cap_status, try_deny_request, try_dial,
    try_dial_reason, try_fleet_rendezvous, try_l3_state, try_list_pending, try_list_warm,
    try_mount, try_open, try_open_reason, try_ping, try_ping_verdict, try_pty_reason, try_remote_lockdown,
    try_reconfigure_to, try_reconfigure_with, try_reload, try_reload_expose, try_resize, try_revocation_sync,
    try_unmount, try_wake, try_depart, warm_pty_end_reason,
};

#[cfg(not(unix))]
#[allow(unused_imports)]
pub use stub::{
    daemon_present, daemon_responds, forward_probe, try_access_sync, try_approve_request,
    try_cap_status, try_deny_request, try_fleet_rendezvous, try_list_pending, try_list_warm,
    try_ping, try_ping_verdict, try_reconfigure_to, try_reconfigure_with, try_reload, try_remote_lockdown, try_revocation_sync, try_wake,
    try_depart,
};

// --------------------------------------------------------------- unix impl ----
#[cfg(unix)]
mod imp {
    use super::{control_sock_path, reuse_disabled};
    use anyhow::{anyhow, Result};
    use filament_peerloop::control::{Req, ReqKind};
    use serde_json::{json, Value};
    use std::path::{Path, PathBuf};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::mpsc;

    /// Read a single newline-terminated line, byte at a time, so we never consume
    /// the raw stream bytes that follow the JSON line. Lines are tiny, so cheap.
    async fn read_line(s: &mut UnixStream, max: usize) -> Result<String> {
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

    // ----------------------------------------------------------------- client -

    /// Cheap probe: is a local `up` daemon listening on the control socket? Lets
    /// callers (e.g. `forward`) tell "ride the warm link" from "cold-establish as
    /// a new identity" UP FRONT, so they can report the right ready-state and not
    /// surprise the user with a second presence on the peer. A bare connect the
    /// daemon accepts then drops on our disconnect (harmless: its reader just sees
    /// EOF). Honors the warm-reuse opt-out.
    pub async fn daemon_present() -> bool {
        if reuse_disabled() {
            return false;
        }
        UnixStream::connect(control_sock_path()).await.is_ok()
    }

    /// Try to DIAL `peer`'s OVERLAY address:`port` through the daemon's L3 plane
    /// (an `expose`d overlay service, which an L2 loopback open cannot reach), and
    /// on a userspace node the only way to reach `<device>:port` at all. The
    /// daemon resolves `peer` to its verified overlay address itself (never client-
    /// asserted). Returns the bridged socket, or `None` if there is no daemon / the
    /// peer is unknown / L3 is down, so the caller can report a clean failure.
    pub async fn try_dial(peer: &str, port: u16) -> Option<UnixStream> {
        try_dial_reason(peer, port).await.ok()
    }

    /// Like `try_dial`, but reports WHY the daemon said no: `Err(Some(reason))`
    /// is the daemon's answer (unknown peer, the dial refused or timed out),
    /// `Err(None)` means there was no daemon to ask. The proxy needs the
    /// difference to pick the right SOCKS reply instead of hanging.
    pub async fn try_dial_reason(
        peer: &str,
        port: u16,
    ) -> std::result::Result<UnixStream, Option<String>> {
        if reuse_disabled() {
            return Err(None);
        }
        let mut s = UnixStream::connect(control_sock_path()).await.map_err(|_| None)?;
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
        Err(Some(v["err"].as_str().unwrap_or("rejected").to_string()))
    }

    /// Try to open an L2 stream to `peer:rport` THROUGH a local daemon's warm
    /// link. Returns the connected socket (positioned for raw bytes) on success,
    /// or `None` if there is no daemon, no warm link, or any protocol error, so
    /// the caller falls back to a fresh establish. Never errors: a miss is `None`.
    pub async fn try_open(peer: &str, rport: u16) -> Option<UnixStream> {
        if reuse_disabled() {
            return None;
        }
        try_open_at(&control_sock_path(), peer, rport).await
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

    /// Like `try_open`, but reports WHY the daemon said no, as `try_pty_reason`
    /// does: `Err(Some("refused: ..."))` is the PEER's answer and definitive.
    pub async fn try_open_reason(
        peer: &str,
        rport: u16,
    ) -> std::result::Result<UnixStream, Option<String>> {
        if reuse_disabled() {
            return Err(None);
        }
        let mut s = UnixStream::connect(control_sock_path()).await.map_err(|_| None)?;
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
        Err(Some(v["err"].as_str().unwrap_or("rejected").to_string()))
    }

    /// One probe open of `peer`:`rport` through the daemon's warm link, closed
    /// at once. `Some(Ok)` = the peer accepted, `Some(Err(reason))` = the peer
    /// refused, `None` = no warm path to ask through (unknown).
    pub async fn forward_probe(peer: &str, rport: u16) -> Option<std::result::Result<(), String>> {
        match try_open_reason(peer, rport).await {
            Ok(_sock) => Some(Ok(())), // dropping it closes the bridged stream
            Err(Some(r)) if r.starts_with("refused:") => {
                Some(Err(r.trim_start_matches("refused:").trim().to_string()))
            }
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
    pub async fn try_pty_reason(
        peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str, keep: bool,
    ) -> std::result::Result<UnixStream, Option<String>> {
        if reuse_disabled() {
            return Err(None);
        }
        let mut s = UnixStream::connect(control_sock_path()).await.map_err(|_| None)?;
        let mut req = json!({ "op": "pty", "peer": peer, "session": session, "cols": cols, "rows": rows, "term": term });
        // #927: a named session outlives its client; the bridge detaches it.
        if keep {
            req["keep"] = json!(true);
        }
        if !cmd.is_empty() {
            req["cmd"] = json!(cmd);
        }
        if let Some(ask) = crate::access_ask::pty_ask() {
            req["ask"] = ask.to_json();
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
        Err(Some(v["err"].as_str().unwrap_or("rejected").to_string()))
    }

    pub async fn try_pty(peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str) -> Option<UnixStream> {
        if reuse_disabled() {
            return None;
        }
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn warm_pty_end_reason(session: &str) -> Option<super::WarmPtyEnd> {
        for attempt in 0..6 {
            if let Some(reason) = warm_pty_end_reason_once(session).await {
                return Some(reason);
            }
            if attempt < 5 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        None
    }

    async fn warm_pty_end_reason_once(session: &str) -> Option<super::WarmPtyEnd> {
        if reuse_disabled() {
            return None;
        }
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
        let mut line = serde_json::to_vec(&json!({ "op": "warm-pty-reason", "session": session })).ok()?;
        line.push(b'\n');
        s.write_all(&line).await.ok()?;
        s.flush().await.ok()?;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(1), read_line(&mut s, 4096))
            .await
            .ok()?
            .ok()?;
        let v: Value = serde_json::from_str(&reply).ok()?;
        super::parse_warm_pty_end(&v)
    }

    /// Relay a window-size change to an already-open warm PTY (by `session`),
    /// over a fresh short control connection. Best-effort and fire-and-forget.
    pub async fn try_resize(session: &str, cols: u16, rows: u16) {
        if reuse_disabled() {
            return;
        }
        let Ok(mut s) = UnixStream::connect(control_sock_path()).await else { return };
        let req = json!({ "op": "resize", "session": session, "cols": cols, "rows": rows });
        if let Ok(mut line) = serde_json::to_vec(&req) {
            line.push(b'\n');
            let _ = s.write_all(&line).await;
            let _ = s.flush().await;
        }
    }

    /// Run the ssh `shell-bootstrap` THROUGH a local daemon's warm link: the
    /// daemon asks `peer` for its ssh host keys over its existing link (no cold
    /// establish) and relays the peer's verdict. Returns the ack JSON
    /// (`{"ok":true,"hostkeys":[...],"user":...}`) on success, or `None` (no
    /// daemon / no warm link / deny / timeout / protocol error) so the caller
    /// falls back to the cold `shell_bootstrap`. The reply is deferred on the
    /// daemon side (it awaits the peer), so we bound our own wait too.
    pub async fn try_bootstrap(peer: &str, ssh_port: u16) -> Option<Value> {
        if reuse_disabled() {
            return None;
        }
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
        let req = json!({ "op": "bootstrap", "peer": peer, "ssh_port": ssh_port });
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
        (v["ok"].as_bool() == Some(true)).then_some(v)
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
    pub async fn try_remote_lockdown(peer: &str, approval: Option<&Value>) -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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

    pub async fn try_ping(peer: &str) -> Option<Value> {
        if reuse_disabled() {
            return None;
        }
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_ping_verdict(peer: &str) -> Result<Value, String> {
        let no_reply = || "no reply".to_string();
        let mut s = UnixStream::connect(control_sock_path()).await.map_err(|_| no_reply())?;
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
    pub async fn try_reconfigure_to(key: &str, value: Option<&str>) -> Option<Value> {
        try_reconfigure_with(key, value, None).await
    }

    /// [`try_reconfigure_to`] with the owner's approval for turning lockdown
    /// off.
    pub async fn try_reconfigure_with(key: &str, value: Option<&str>, approval: Option<&Value>) -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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

    /// Arm the local daemon for enrollment: tell it an auth key is outstanding.
    /// key_id = enroll_pub hex for dedup, expiry = absolute unix seconds.
    ///
    /// REMOVED (#205/#211): arming no longer goes through IPC at all. The mint
    /// writes armed.json directly and the daemon's per-tick arm-gate reads it,
    /// so this function (and the Arm ReqKind, and the ArmOutcome enum) are gone.
    /// The #211 ready-banner work (serve_at's ready oneshot) stays: that is
    /// about the banner meaning "serving", not about arming.

    /// Ask the running daemon to re-read `expose.json` and reconcile its overlay
    /// listeners (used by `tunlion expose`/`unexpose`). Returns the daemon reply
    /// (`{"ok":true,"live":<bool>,"count":<n>}`) or `None` if no daemon answered.
    pub async fn try_reload_expose() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_l3_state() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_wake() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_depart() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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

    pub async fn try_revocation_sync() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_access_sync() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
        let mut line = serde_json::to_vec(&json!({ "op": "access-sync" })).ok()?;
        line.push(b'\n');
        s.write_all(&line).await.ok()?;
        s.flush().await.ok()?;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), read_line(&mut s, 1024))
            .await
            .ok()?
            .ok()?;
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
    pub async fn try_reload() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_mount(peer: &str, remote: &str, local: &str, read_only: bool, auto_restore: bool, port: u16) -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_unmount(target: &str) -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_list_mounts() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_mount_health(target: &str) -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn daemon_responds(wait: std::time::Duration) -> Option<bool> {
        let probe = async {
            let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_cap_status() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_list_pending() -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_list_warm() -> Option<Value> {
        try_list_warm_at(&control_sock_path()).await
    }

    /// `try_list_warm` against an explicit socket path for hermetic tests.
    pub async fn try_list_warm_at(path: &Path) -> Option<Value> {
        let mut s = UnixStream::connect(path).await.ok()?;
        let mut line = serde_json::to_vec(&json!({ "op": "list-warm" })).ok()?;
        line.push(b'\n');
        s.write_all(&line).await.ok()?;
        s.flush().await.ok()?;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(1), read_line(&mut s, 16384))
            .await.ok()?.ok()?;
        let v: Value = serde_json::from_str(&reply).ok()?;
        (v["ok"].as_bool() == Some(true)).then_some(v)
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
    pub async fn try_fleet_rendezvous(name: &str) -> Option<String> {
        const RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(12);
        const RETRY_STEP: std::time::Duration = std::time::Duration::from_millis(500);
        let deadline = tokio::time::Instant::now() + RETRY_WINDOW;
        loop {
            match fleet_rendezvous_once(name).await {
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

    enum BrokerReply {
        Secret(String),
        NoDaemon,
        /// The daemon is serving but currently holds no verified link to the
        /// named sibling. Transient; worth one bounded wait.
        NoVerifiedLink,
        /// Any other refusal: never retried.
        Refused,
    }

    async fn fleet_rendezvous_once(name: &str) -> BrokerReply {
        let Some(mut s) = UnixStream::connect(control_sock_path()).await.ok() else {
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
    pub async fn try_approve_request(id: u64, allow: &str, expires: Option<u64>) -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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
    pub async fn try_deny_request(id: u64) -> Option<Value> {
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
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

    // ----------------------------------------------------------------- daemon -

    /// Bind the control socket and forward each parsed request to `tx` (the
    /// daemon event loop). Removes a stale socket file first; `daemon_alive()`
    /// already guards against two live daemons. Sets mode 0600.
    pub async fn serve(tx: mpsc::UnboundedSender<Req>) -> Result<()> {
        serve_at(control_sock_path(), tx, None).await
    }

    /// `serve` against an explicit socket path (tests pass a hermetic path).
    /// `ready`, when given, fires the moment the listener has BOUND: the socket
    /// is accepting from that instant. #211: callers who print "the daemon is
    /// up" must not print it until this fires, or a sibling process races the
    /// bind.
    pub async fn serve_at(path: PathBuf, tx: mpsc::UnboundedSender<Req>, ready: Option<tokio::sync::oneshot::Sender<()>>) -> Result<()> {
        // A private directory (0700, ours, not writable by anyone else) before
        // anything is bound in it: the short fallback lives under /tmp.
        crate::platform::prepare_socket_dir(&path)
            .map_err(|e| anyhow!("cannot prepare the control socket directory for {}: {e}", path.display()))?;
        let _ = std::fs::remove_file(&path); // clear a stale leftover
        let listener = UnixListener::bind(&path)
            .map_err(|e| anyhow!("cannot bind the control socket {} ({} bytes): {e}", path.display(), path.as_os_str().len()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
        crate::ui::trace(&format!("tunlion: control socket at {}", path.display()));
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            let tx = tx.clone();
            // Read the request off the loop so a slow/garbage client cannot stall
            // the daemon; only a well-formed request reaches the event loop.
            tokio::spawn(async move {
                // Exec requests carry the final argv/env as a JSON array, so a
                // long `rsync` command can exceed the old 4 KiB probe bound.
                // The socket is 0600 and local; 1 MiB caps one abusive client
                // while leaving ordinary long command lines intact.
                let line = match read_line(&mut sock, 1024 * 1024).await {
                    Ok(l) => l,
                    Err(_) => return,
                };
                let v: Value = match serde_json::from_str(&line) {
                    Ok(v) => v,
                    Err(_) => return,
                };
                let kind = match v["op"].as_str() {
                    // Capability probe for the warm `exec` op. Answered HERE,
                    // without touching the daemon loop, so a newer CLI can tell
                    // "this daemon understands exec" from an OLDER daemon that
                    // merely closes on an unknown op. Without it, that close
                    // would look like a lost reply AFTER an exec might have
                    // started, and the only safe answer (do not replay) would
                    // make exec fail against a stale daemon.
                    Some("exec-cap") => {
                        let _ = sock.write_all(b"{\"ok\":true}\n").await;
                        let _ = sock.flush().await;
                        return;
                    }
                    Some("open") => {
                        let Some(peer) = v["peer"].as_str().map(str::to_string) else { return };
                        let Some(rport) = v["rport"].as_u64().and_then(|n| u16::try_from(n).ok()) else { return };
                        ReqKind::Open { peer, rport }
                    }
                    Some("dial") => {
                        let Some(peer) = v["peer"].as_str().map(str::to_string) else { return };
                        let Some(port) = v["port"].as_u64().and_then(|n| u16::try_from(n).ok()) else { return };
                        ReqKind::Dial { peer, port }
                    }
                    Some("pty") => {
                        let Some(peer) = v["peer"].as_str().map(str::to_string) else { return };
                        let Some(session) = v["session"].as_str().filter(|s| !s.is_empty() && s.len() <= 128).map(str::to_string) else { return };
                        let cols = v["cols"].as_u64().unwrap_or(80) as u16;
                        let rows = v["rows"].as_u64().unwrap_or(24) as u16;
                        let term = v["term"].as_str().filter(|s| !s.is_empty() && s.len() <= 64).unwrap_or("xterm-256color").to_string();
                        let cmd = v["cmd"].as_str().unwrap_or("").to_string();
                        let ask = filament_peerloop::consent::Ask::from_json(&v["ask"]);
                        let keep = v["keep"].as_bool().unwrap_or(false);
                        ReqKind::Pty { peer, session, cols, rows, term, cmd, ask, keep }
                    }
                    Some("resize") => {
                        let Some(session) = v["session"].as_str().map(str::to_string) else { return };
                        let cols = v["cols"].as_u64().unwrap_or(80) as u16;
                        let rows = v["rows"].as_u64().unwrap_or(24) as u16;
                        ReqKind::Resize { session, cols, rows }
                    }
                    Some("exec") => {
                        // Local 0600 socket, but still bounded: an argv/env list
                        // that cannot fit the same limits the cold frame parses
                        // is a malformed request, not something to buffer.
                        let Some(peer) = v["peer"]
                            .as_str()
                            .filter(|s| !s.is_empty() && s.len() <= 256)
                            .map(str::to_string)
                        else { return };
                        let Some(argv) = v["argv"].as_array().and_then(|a| {
                            a.iter()
                                .map(|x| x.as_str().map(str::to_string))
                                .collect::<Option<Vec<String>>>()
                        }) else { return };
                        if argv.is_empty() || argv.len() > 4096 {
                            return;
                        }
                        let cwd = v["cwd"]
                            .as_str()
                            .filter(|s| s.len() <= 4096)
                            .map(str::to_string);
                        let env = v["env"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str())
                                    .filter(|s| s.len() <= 4096)
                                    .map(str::to_string)
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        if env.len() > 4096 {
                            return;
                        }
                        let tty = v["tty"].as_bool().unwrap_or(false);
                        let ask = filament_peerloop::consent::Ask::from_json(&v["ask"]);
                        ReqKind::Exec { peer, argv, cwd, env, tty, ask }
                    }
                    Some("send-link") => {
                        // Bounded like exec: a local 0600 socket, but a list
                        // longer than any send offers is malformed, not buffered.
                        let Some(peer) = v["peer"]
                            .as_str()
                            .filter(|s| !s.is_empty() && s.len() <= 256)
                            .map(str::to_string)
                        else { return };
                        let Some(ids) = v["ids"].as_array().and_then(|a| {
                            a.iter()
                                .map(|x| x.as_str().filter(|s| !s.is_empty() && s.len() <= 256).map(str::to_string))
                                .collect::<Option<Vec<String>>>()
                        }) else { return };
                        if ids.is_empty() || ids.len() > 65536 {
                            return;
                        }
                        let any = v["any"].as_bool().unwrap_or(false);
                        ReqKind::SendLink { peer, ids, any }
                    }
                    Some("bootstrap") => {
                        let Some(peer) = v["peer"].as_str().map(str::to_string) else { return };
                        let ssh_port = v["ssh_port"].as_u64().and_then(|n| u16::try_from(n).ok()).unwrap_or(22);
                        ReqKind::Bootstrap { peer, ssh_port }
                    }
                    Some("ping") => {
                        let Some(peer) = v["peer"].as_str().map(str::to_string) else { return };
                        ReqKind::Ping { peer }
                    }
                    Some("remote-lockdown") => {
                        let Some(peer) = v["peer"].as_str().map(str::to_string) else { return };
                        let approval = v.get("approval").filter(|a| a.is_object()).cloned();
                        ReqKind::RemoteLockdown { peer, approval }
                    }
                    Some("reconfigure") => {
                        let Some(key) = v["key"].as_str().filter(|s| !s.is_empty() && s.len() <= 64).map(str::to_string) else { return };
                        let value = v["value"].as_str().filter(|s| s.len() <= 64).map(str::to_string);
                        let approval = v.get("approval").filter(|a| a.is_object()).cloned();
                        ReqKind::Reconfigure { key, value, approval }
                    }
                    Some("reload-expose") => ReqKind::ReloadExpose,
                    Some("l3-state") => ReqKind::L3State,
                    Some("wake") => ReqKind::Wake,
                    Some("revocation-sync") => ReqKind::RevocationSync,
                    Some("access-sync") => ReqKind::AccessSync,
                    Some("depart") => ReqKind::Depart,
                    Some("reload") => ReqKind::Reload,
                    Some("mount") => {
                        let Some(peer) = v["peer"].as_str().map(str::to_string) else { return };
                        let Some(remote) = v["remote"].as_str().map(str::to_string) else { return };
                        let Some(local) = v["local"].as_str().map(str::to_string) else { return };
                        let read_only = v["read_only"].as_bool().unwrap_or(false);
                        let auto_restore = v["auto_restore"].as_bool().unwrap_or(false);
                        let port = v["port"].as_u64().unwrap_or(22) as u16;
                        ReqKind::Mount { peer, remote, local, read_only, auto_restore, port }
                    }
                    Some("unmount") => {
                        let Some(target) = v["target"].as_str().map(str::to_string) else { return };
                        ReqKind::Unmount { target }
                    }
                    Some("list-mounts") => ReqKind::ListMounts,
                    Some("mount-health") => {
                        let Some(target) = v["target"].as_str().map(str::to_string) else { return };
                        ReqKind::MountHealth { target }
                    }
                    Some("cap-status") => ReqKind::CapStatus,
                    Some("list-warm") => ReqKind::ListWarm,
                    Some("warm-pty-reason") => {
                        let Some(session) = v["session"].as_str().map(str::to_string) else { return };
                        ReqKind::WarmPtyReason { session }
                    }
                    Some("fleet-rendezvous") => {
                        let Some(name) = v["name"].as_str().map(str::to_string) else { return };
                        ReqKind::FleetRendezvous { name }
                    }
                    Some("list-pending") => ReqKind::ListPending,
                    Some("approve-request") => {
                        let Some(id) = v["id"].as_u64() else { return };
                        let Some(allow) = v["allow"].as_str().map(str::to_string) else { return };
                        // A grant with no end is asked for by name, never
                        // by a missing or malformed number.
                        let expires = if v["never"].as_bool() == Some(true) {
                            None
                        } else {
                            let Some(e) = v["expires"].as_u64() else { return };
                            Some(e)
                        };
                        ReqKind::ApproveRequest { id, allow, expires }
                    }
                    Some("deny-request") => {
                        let Some(id) = v["id"].as_u64() else { return };
                        ReqKind::DenyRequest { id }
                    }
                    _ => return,
                };
                let _ = tx.send(Req { kind, sock });
            });
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn control_sock_path_ends_with_socket_name() {
            let _cfg = crate::tests::scratch_config_dir("control_sock_path_ends_with_socket_name");
            // Whatever the test environment's config dir, the resolved path is a
            // bindable socket path: under the limit, and named `.sock`.
            let p = control_sock_path();
            assert!(p.as_os_str().len() < crate::platform::SOCKET_PATH_MAX, "{}", p.display());
            assert_eq!(p.extension().and_then(|e| e.to_str()), Some("sock"), "{}", p.display());
            // A short config dir keeps the socket where it always was.
            let short = std::path::Path::new("/home/u/.config/tunlion");
            assert_eq!(
                crate::platform::control_socket_path(&short.join("control.sock"), short),
                short.join("control.sock")
            );
        }

        #[test]
        fn an_overlong_config_dir_gets_a_short_private_socket_path() {
            // The first-time-user sandbox that found this was 110 bytes deep.
            let deep = std::path::PathBuf::from(format!("/home/u/{}/tunlion", "d".repeat(120)));
            let a = crate::platform::control_socket_path(&deep.join("control.sock"), &deep);
            assert!(a.as_os_str().len() < crate::platform::SOCKET_PATH_MAX, "{}", a.display());
            assert!(
                a.parent().and_then(|d| d.file_name()).is_some_and(|n| n.to_string_lossy().starts_with("tunlion-")),
                "{}",
                a.display()
            );
            // Deterministic (daemon and client must meet) and per-config.
            assert_eq!(a, crate::platform::control_socket_path(&deep.join("control.sock"), &deep));
            let other = std::path::PathBuf::from(format!("/home/v/{}/tunlion", "d".repeat(120)));
            assert_ne!(a, crate::platform::control_socket_path(&other.join("control.sock"), &other));
        }

        #[tokio::test]
        async fn request_line_round_trips_and_pipes_raw_bytes() {
            let dir = format!("/tmp/filament-ctl-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            let (tx, mut rx) = mpsc::unbounded_channel::<Req>();
            let server = tokio::spawn(serve_at(path.clone(), tx, None));

            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let p = path.clone();
            let client = tokio::spawn(async move { try_open_at(&p, "homebox", 22).await });

            let req = rx.recv().await.expect("request reached the loop");
            match &req.kind {
                ReqKind::Open { peer, rport } => {
                    assert_eq!(peer, "homebox");
                    assert_eq!(*rport, 22);
                }
                _ => panic!("expected an Open request"),
            }
            let mut daemon_side = req.accept().await;

            let mut client_side = client.await.unwrap().expect("client got ok");
            client_side.write_all(b"ping").await.unwrap();
            client_side.flush().await.unwrap();
            let mut got = [0u8; 4];
            daemon_side.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
            daemon_side.write_all(b"pong").await.unwrap();
            daemon_side.flush().await.unwrap();
            let mut back = [0u8; 4];
            client_side.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"pong");

            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn list_warm_is_a_passive_snapshot_request() {
            let dir = format!("/tmp/filament-ctl-warm-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            let (tx, mut rx) = mpsc::unbounded_channel::<Req>();
            let server = tokio::spawn(serve_at(path.clone(), tx, None));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;

            let p = path.clone();
            let client = tokio::spawn(async move { try_list_warm_at(&p).await });
            let req = rx.recv().await.expect("snapshot request reached daemon");
            assert!(matches!(&req.kind, ReqKind::ListWarm));
            req.reply(&json!({
                "ok": true,
                "links": [{"name": "box", "warm": true, "direct": true, "route": "direct-quic"}]
            })).await;
            let reply = client.await.unwrap().expect("snapshot reply");
            assert_eq!(reply["links"][0]["warm"], true);

            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn list_warm_without_daemon_returns_none() {
            let path = PathBuf::from(format!("/tmp/filament-ctl-warm-missing-{}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            assert!(try_list_warm_at(&path).await.is_none());
        }

        /// The capability probe is answered by the socket server itself, so a
        /// newer CLI can tell THIS daemon from a stale one that closes unknown
        /// ops. It never reaches the daemon loop and starts nothing.
        #[tokio::test]
        async fn exec_cap_probe_is_answered_without_starting_work() {
            let dir = format!("/tmp/filament-ctl-exec-cap-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            let (tx, mut rx) = mpsc::unbounded_channel::<Req>();
            let server = tokio::spawn(serve_at(path.clone(), tx, None));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;

            let mut s = UnixStream::connect(&path).await.unwrap();
            s.write_all(b"{\"op\":\"exec-cap\"}\n").await.unwrap();
            s.flush().await.unwrap();
            let reply = read_line(&mut s, 256).await.unwrap();
            let v: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(v["ok"].as_bool(), Some(true));
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
                    .await
                    .is_err(),
                "the probe must not reach the daemon loop"
            );
            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// The warm-execop request keeps argv as an ARRAY (never joined or
        /// re-parsed) and every field the cold exec frame carries. This is the
        /// parse half; the byte framing is tested in `exec_frame`.
        #[tokio::test]
        async fn exec_request_parses_argv_verbatim() {
            let dir = format!("/tmp/filament-ctl-exec-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            let (tx, mut rx) = mpsc::unbounded_channel::<Req>();
            let server = tokio::spawn(serve_at(path.clone(), tx, None));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;

            let mut s = UnixStream::connect(&path).await.unwrap();
            let line = json!({
                "op": "exec",
                "peer": "box",
                "argv": ["printf", "%s\\n", "a b", "*.log"],
                "cwd": "/tmp",
                "env": ["K=V"],
                "tty": false,
            })
            .to_string()
                + "\n";
            s.write_all(line.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            let req = rx.recv().await.expect("exec request reached the daemon");
            match &req.kind {
                ReqKind::Exec { peer, argv, cwd, env, tty, .. } => {
                    assert_eq!(peer, "box");
                    assert_eq!(
                        argv.iter().map(String::as_str).collect::<Vec<_>>(),
                        vec!["printf", "%s\\n", "a b", "*.log"]
                    );
                    assert_eq!(cwd.as_deref(), Some("/tmp"));
                    assert_eq!(env.len(), 1);
                    assert_eq!(env[0], "K=V");
                    assert!(!tty);
                }
                _ => panic!("expected an Exec request"),
            }
            req.reject("no warm path: no live link to that peer").await;
            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn a_malformed_exec_request_never_reaches_the_daemon() {
            let dir = format!("/tmp/filament-ctl-exec-bad-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            let (tx, mut rx) = mpsc::unbounded_channel::<Req>();
            let server = tokio::spawn(serve_at(path.clone(), tx, None));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;

            let mut s = UnixStream::connect(&path).await.unwrap();
            let line = json!({ "op": "exec", "peer": "box", "argv": [] }).to_string() + "\n";
            s.write_all(line.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
                    .await
                    .is_err(),
                "an empty argv must be dropped, not handed to the daemon"
            );
            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[tokio::test]
        async fn reject_makes_client_fall_back() {
            let dir = format!("/tmp/filament-ctl-rej-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            let (tx, mut rx) = mpsc::unbounded_channel::<Req>();
            let server = tokio::spawn(serve_at(path.clone(), tx, None));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let p = path.clone();
            let client = tokio::spawn(async move { try_open_at(&p, "nope", 22).await });
            let req = rx.recv().await.unwrap();
            req.reject("no warm link").await;
            let res = client.await.unwrap();
            assert!(res.is_none(), "a reject yields None so the caller falls back");
            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

// -------------------------------------------------------- non-unix fallback ----
#[cfg(not(unix))]
mod stub {
    use serde_json::Value;
    // `Req` (uninhabited on this platform) now comes from the peer-loop crate;
    // see the re-export at the top of this file.

    /// No control socket here, so no daemon can be asked to apply a
    /// revocation now; `None` makes the command say it applies within a few
    /// seconds (the daemon's own store scan) or at the next start.
    pub async fn try_revocation_sync() -> Option<Value> {
        None
    }

    #[allow(dead_code)]
    pub async fn try_access_sync() -> Option<Value> {
        None
    }

    /// No control socket here: the owner's offline budget removes the box.
    pub async fn try_depart() -> Option<Value> {
        None
    }

    /// No control socket here, so no daemon can be asked to reload onto an
    /// updated binary; `update` then prints how to restart it instead.
    pub async fn try_reload() -> Option<Value> {
        None
    }

    /// No warm daemon bridge exists on this platform, so there is no recorded
    /// close reason to ask for.
    pub async fn warm_pty_end_reason(_session: &str) -> Option<super::WarmPtyEnd> {
        None
    }

    /// No control socket on this platform, so there is never a warm daemon link
    /// to ping. Callers (`ping`, `forward`) treat `None` as "no daemon" and fall
    /// back to a fresh establish. Present so the `via_daemon`-gated call sites —
    /// dead here, since `via_daemon` is always false on non-unix — still compile.
    pub async fn try_ping(_peer: &str) -> Option<Value> {
        None
    }

    /// No control socket here: no daemon to reach another device through.
    pub async fn try_remote_lockdown(_peer: &str, _approval: Option<&serde_json::Value>) -> Option<Value> {
        None
    }

    /// No control socket here: the daemon never answers.
    pub async fn try_ping_verdict(_peer: &str) -> Result<Value, String> {
        Err("no reply".to_string())
    }

    /// No control socket here (#205), so there is no loop to wake; the
    /// daemon's own tick picks up armed.json, exactly as before Wake existed.
    pub async fn try_wake() -> Option<Value> {
        None
    }

    /// No control socket on this platform, so there is no daemon to query for
    /// capability status. Callers treat `None` as "no daemon reply" and degrade
    /// gracefully. Present so the unconditional call sites compile on non-unix.
    pub async fn try_cap_status() -> Option<Value> {
        None
    }

    /// No control socket here, so there is no daemon consent queue to list.
    /// Callers treat `None` as "no daemon reply" and degrade gracefully.
    pub async fn try_list_pending() -> Option<Value> {
        None
    }

    /// There is no control socket on this platform, so there is never a daemon
    /// to reach. Callers use this to decide whether a daemon-mediated path is
    /// available at all, and here it never is.
    pub async fn daemon_present() -> bool {
        false
    }

    /// No control socket here, so whether the daemon answers is unknown, which
    /// is not the same as "it does not": `status` says nothing rather than guess.
    pub async fn daemon_responds(_wait: std::time::Duration) -> Option<bool> {
        None
    }

    /// No control socket here, so a setting cannot be pushed into a running
    /// daemon; the honest answer is "on the next start", which is what a
    /// `live: false` reply says.
    pub async fn try_reconfigure_to(_key: &str, _value: Option<&str>) -> Option<Value> {
        Some(serde_json::json!({ "ok": true, "live": false }))
    }

    pub async fn try_reconfigure_with(
        _key: &str,
        _value: Option<&str>,
        _approval: Option<&serde_json::Value>,
    ) -> Option<Value> {
        None
    }

    /// No control socket here, so no daemon can broker a rendezvous. `None`
    /// means the caller finds the peer itself, which is the pre-existing path.
    pub async fn try_fleet_rendezvous(_name: &str) -> Option<String> {
        None
    }

    pub async fn try_list_warm() -> Option<Value> {
        None
    }

    /// No control socket here, so no daemon to probe a forward through.
    pub async fn forward_probe(
        _peer: &str,
        _rport: u16,
    ) -> Option<std::result::Result<(), String>> {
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
    pub async fn try_approve_request(_id: u64, _allow: &str, _expires: Option<u64>) -> Option<Value> {
        None
    }

    /// No control socket here, so there is no daemon consent queue to deny
    /// against. Callers treat `None` as "no daemon reply" and degrade gracefully.
    pub async fn try_deny_request(_id: u64) -> Option<Value> {
        None
    }
}

#[cfg(test)]
mod warm_pty_end_tests {
    use super::{WarmPtyEnd, parse_warm_pty_end};
    use serde_json::json;

    /// The three answers a daemon gives, and the one an older daemon gives
    /// (no `exited` field): nothing recorded, which the client resumes.
    #[test]
    fn warm_pty_reason_replies_parse() {
        assert_eq!(parse_warm_pty_end(&json!({"ok": true, "exited": true})), Some(WarmPtyEnd::Exited));
        assert_eq!(
            parse_warm_pty_end(&json!({"ok": true, "reason": "revoked"})),
            Some(WarmPtyEnd::Reason("revoked".into()))
        );
        assert_eq!(parse_warm_pty_end(&json!({"ok": true})), None);
        assert_eq!(parse_warm_pty_end(&json!({"ok": false, "exited": true})), None);
    }
}
