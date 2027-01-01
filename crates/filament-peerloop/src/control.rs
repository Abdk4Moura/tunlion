//! The local control socket's request/reply surface: the TYPES, not the server.
//!
//! `ReqKind` is what a warm-reuse client asks the daemon to do over its warm
//! link; `Req` is one parsed request, the kind plus the client's socket. They
//! moved here from `cli/src/ctl.rs` (issue #465) so the daemon receive loop can
//! name its own request type without reaching into a CLI module. The Unix-socket
//! server (`serve_at`) and every handler body stay in the CLI; the client probes
//! (`try_open`, `try_pty`, ...) are in the `tunlion-client` crate.
//!
//! WHAT IS NOT HERE: nothing. Every `ReqKind` payload is plain data (`String`,
//! `u16`, `u64`, `bool`), so no CLI type (`Conn`, `Link`, `DaemonMounts`, a path
//! type) crosses the crate boundary. `Req` holds only the kind and a
//! [`ControlStream`] (a unix socket or a Windows named pipe; see
//! `tunlion_client::transport`).
//!
//! WIRE SHAPE: these types are NOT serialized. There is no serde derive here and
//! there never was; the control protocol is one hand-written JSON request line
//! and one hand-written JSON reply line. The client builds the request line with
//! `json!` (in `tunlion-client`) and the daemon's `serve_at` parses it field by
//! field (in `cli/src/ctl.rs`); the reply writers below emit exactly the bytes they emitted
//! before the move. Moving a type that never touches the wire cannot change it.

use serde_json::Value;
use tokio::io::AsyncWriteExt;
pub use tunlion_client::ControlStream;

/// What a warm-reuse client is asking the daemon to do over its warm link.
#[derive(Clone)]
pub enum ReqKind {
    /// Open one raw L2 stream to `peer`'s localhost:`rport` (nc/ssh/forward).
    Open {
        peer: String,
        rport: u16,
        /// When the daemon stops holding this request for a link still in
        /// flight (set by the daemon the first time it holds it; a client
        /// never sends it). See [`ReqKind::holdable`].
        hold_until: Option<filament_transport::clock::Instant>,
    },
    /// Dial `peer`'s OVERLAY address:`port` over L3 (reaches an `expose`d overlay
    /// service; the daemon resolves the peer to its verified overlay addr). The
    /// proxy device path uses this as a FALLBACK after the L2 `Open`.
    Dial { peer: String, port: u16 },
    /// Open a PTY shell on `peer` (the warm pty fast path). `session` keys the
    /// peer's persistent PTY so a later reconnect reattaches the same shell.
    /// `cmd` is non-empty for one-shot exec (mirrors the cold pty-open cmd field).
    ///
    /// `keep`: the client NAMED this session (`TUNLION_SHELL_SESSION`) so a
    /// later run can pick it up. When such a client goes away the bridge
    /// DETACHES the remote session instead of ending it (#927).
    /// `resume_from`: a reattach of `session` by a client that already showed
    /// that many bytes of it (resume-only, the replay starts there).
    Pty {
        peer: String,
        session: String,
        cols: u16,
        rows: u16,
        term: String,
        cmd: String,
        ask: Option<crate::consent::Ask>,
        keep: bool,
        account: Option<String>,
        resume_from: Option<u64>,
        /// When the daemon stops holding this request for a replacement link
        /// still connecting (set by the daemon the first time it holds it; a
        /// client never sends it).
        hold_until: Option<filament_transport::clock::Instant>,
    },
    /// Relay a window-size change to an already-open warm PTY (by `session`).
    Resize { session: String, cols: u16, rows: u16 },
    /// Why a finished warm PTY bridge ended, if the peer sent a scoped close.
    /// The bridge records the peer's `l2-close{err}` before tearing the socket
    /// down, so a one-shot client can report the same nonzero reason the cold
    /// path reports instead of always exiting 0 on EOF. Answer carries
    /// `{"ok":true}` with no reason for a clean end.
    WarmPtyReason { session: String },
    /// Run a ONE-SHOT command over the daemon's existing warm link to `peer`.
    /// The daemon sends the same `exec-open` a cold initiator would (so the
    /// peer's serving/capability/revocation checks run at request time), then
    /// bridges stdin/stdout/stderr/exit over the control socket with the binary
    /// framing in `exec_frame`. A daemon with no live, identity-proven link
    /// answers `no warm path`, which is the client's signal to cold-establish;
    /// once the open is sent there is NO retry (a non-idempotent command must
    /// never run twice). `argv` is final (shell wrapping already applied) and
    /// `env` is `KEY=VALUE`, exactly as the cold exec frame carries them.
    Exec {
        peer: String,
        argv: Vec<String>,
        cwd: Option<String>,
        env: Vec<String>,
        tty: bool,
        /// The asker chose to ask for access if it is refused (`--request`,
        /// the ask line). Carried on the `exec-open` as `ask`.
        ask: Option<crate::consent::Ask>,
        /// The account asked for (`account@device`); the acceptor decides.
        account: Option<String>,
        /// When the daemon stops holding this request for a link that is
        /// still in flight (set by the daemon the first time it holds it; a
        /// client never sends it).
        hold_until: Option<filament_transport::clock::Instant>,
    },
    /// Carry a one-shot `send` over the daemon's existing direct link to `peer`
    /// (see `l2::warm_send`). `ids` are the transfer ids the client will offer;
    /// the daemon routes the peer's answers for exactly those ids back to it.
    /// A daemon with no live direct link answers `no warm path`, which is the
    /// client's signal to build its own link. Nothing is offered before the
    /// reply, so a miss is always safe to fall back from.
    /// `any`: also accept a held link that is not direct (a relayed one). Sent
    /// only to resume a send whose warm link died, when the daemon's repaired
    /// link is what reaches the device now.
    SendLink {
        peer: String,
        ids: Vec<String>,
        any: bool,
        /// When the daemon stops holding this request for a link still in
        /// flight (set by the daemon the first time it holds it; a client
        /// never sends it).
        hold_until: Option<filament_transport::clock::Instant>,
    },
    /// ONE stream to a member over the daemon's link, for every verb that
    /// opens a stream the acceptor answers with an `*-open-ack` (`mount-open`,
    /// `sync-open`, ...). `open` is the open frame without its `sid`: the
    /// daemon allocates the sid, sends it, waits for the answer and replies
    /// `{ok:true, ack}` (or `{ok:false, err}` with `refused: <reason>` when
    /// the peer refused), then reads ONE line from the client (`{}` or
    /// `{"control": {...}}`, a frame to send once the ack is in) and bridges
    /// the raw bytes both ways. A member has no cold dial: this is how it is
    /// reached.
    Stream {
        peer: String,
        open: serde_json::Value,
        /// When the daemon stops holding this request for a link still in
        /// flight (set by the daemon the first time it holds it; a client
        /// never sends it). See [`ReqKind::holdable`].
        hold_until: Option<filament_transport::clock::Instant>,
    },
    /// Run the ssh `shell-bootstrap` over the daemon's warm link instead of a
    /// fresh cold establish: return `peer`'s ssh host keys + login. Nothing is
    /// installed on the peer. The reply is deferred (it awaits the
    /// peer's ack via the event loop), so the daemon stashes the socket rather
    /// than answering inline. `ssh_port` is the port `tunlion ssh` will dial
    /// on the peer's loopback, so the peer can report whether an sshd is
    /// actually listening there (else ssh would fail blindly).
    Bootstrap {
        peer: String,
        ssh_port: u16,
        account: Option<String>,
        /// When the daemon stops holding this request for a link still in
        /// flight (set by the daemon the first time it holds it; a client
        /// never sends it). See [`ReqKind::holdable`].
        hold_until: Option<filament_transport::clock::Instant>,
    },
    /// Report the daemon's live link to `peer` for `tunlion ping`: route,
    /// remote address, RTT, verified name. Answered INLINE (synchronous): all
    /// the facts are local to the daemon (quinn's RTT/addr, the link table), so
    /// unlike Bootstrap there is nothing to await from the peer.
    Ping { peer: String },
    /// Tell the running daemon a setting changed (`tunlion set`). The daemon
    /// re-reads its prefs and applies `key` to its live state where it safely
    /// can (drop-dir, shell policy/user, name, auto-extract), replying
    /// `{"ok":true,"live":<bool>}`: `live:true` = applied without a restart;
    /// `live:false` = the key is woven into startup (relay/server, or arming
    /// the L2 acceptor from cold) and needs `tunlion up`. Answered INLINE.
    /// `value` is the value just set, when the change must act on it rather
    /// than on a re-read of the file (`lockdown`).
    /// `approval` carries the owner's signed approval for turning lockdown off.
    /// Turn lockdown off on the owner's own device `peer`: without
    /// `approval`, ask it for a challenge; with one, send it. Answered with
    /// the peer's reply.
    RemoteLockdown { peer: String, approval: Option<serde_json::Value> },
    Reconfigure { key: String, value: Option<String>, approval: Option<serde_json::Value> },
    /// Tell the daemon to re-read `expose.json` and reconcile its overlay
    /// listeners (`tunlion expose`/`unexpose`). Answered INLINE with
    /// `{"ok":true,"live":true,"count":<n>}` where `n` is the number of ports
    /// now bound; `live:false` if L3 is not up in the daemon.
    ReloadExpose,
    /// Report the daemon's LIVE L3 state (`ready`/`starting`/`down`, mode and
    /// reason) without changing anything. Answered INLINE. A sibling `addr`
    /// or `expose` asks this so it never treats a derived address as usable
    /// when the endpoint never bound.
    L3State,
    /// A no-op that exists to WAKE the daemon loop. The mint sends it right
    /// after writing armed.json so the per-iteration arm gate subscribes the
    /// enrollment channel NOW, instead of on the loop's next idle tick. That
    /// tick cost a joiner up to a second whenever it arrived fast (a phone
    /// scanning the QR code, or a scripted add | join): it reached the empty
    /// channel first and waited. armed.json stays the source of truth -- this
    /// carries no state, so a platform without a control socket loses nothing
    /// but the speed-up. Answered INLINE with `{"ok":true}`.
    Wake,
    /// A forget or revoke changed the device store: re-read it now, close
    /// the links it ends, and reply `{"ok":true,"closed":<n>}` once done
    /// (see revocation_live.rs). Handled inline in the daemon loop.
    RevocationSync,
    /// The persistent access object store changed: re-read it, cut any newly
    /// frozen/removed peers, refresh the L3 gate, and gossip the new objects.
    AccessSync,
    /// Gracefully restart to pick up an updated binary (`tunlion update`).
    /// Handled INLINE: if supervised (systemd), reply then self-SIGTERM so the
    /// supervisor restarts us cleanly; otherwise decline (don't exit into down).
    Reload,
    /// Mount a remote directory via sshfs through the daemon. The daemon
    /// spawns sshfs, tracks the mount, and monitors its health centrally.
    Mount { peer: String, remote: String, local: String, read_only: bool, auto_restore: bool, port: u16 },
    /// Unmount a tunlion mount point by local path.
    Unmount { target: String },
    /// List all daemon-managed mounts and their health status.
    ListMounts,
    /// Check health of a specific mount by local path or mount ID.
    MountHealth { target: String },
    /// Return the daemon's live capability shadow counters (synchronous).
    CapStatus,
    /// Snapshot already-held warm links without probing peers.
    ListWarm,
    /// Broker a one-time private rendezvous with a fleet sibling.
    ///
    /// The daemon already holds a certificate-verified link to that sibling.
    /// It mints a single-use secret, hands it over THAT link, and returns it
    /// here. Both ends then meet on `channel_of(secret)`, where exactly two
    /// parties exist, instead of the fleet channel where every sibling does.
    FleetRendezvous { name: String },
    /// List pending consent requests.
    ListPending,
    /// Approve a pending request by id.
    /// `expires: None` grants with NO END; only ever sent when the owner
    /// confirmed it (`--for never`, or yes to the terminal question).
    ApproveRequest { id: u64, allow: String, expires: Option<u64> },
    /// Deny a pending request by id.
    DenyRequest { id: u64 },
    /// `down` on an ephemeral device (joined with a runner invitation): send
    /// the signed goodbye to the owner over the links this daemon holds, so the
    /// owner removes the box now. Replies `{"ok":true,"told":<n>}`. Handled
    /// inline in the daemon loop, which owns the links; a stop signal cannot
    /// do this, because it drops the loop at once.
    Depart,
}

impl ReqKind {
    /// A warm request the daemon holds while the link to its peer is still in
    /// flight: the peer it is for and its hold deadline. One decision for
    /// every verb that rides a warm link and has sent nothing yet: shell
    /// (`Pty`), exec, send, the ssh bootstrap, the raw stream of nc, ssh's
    /// data link and forward (`Open`), and a member's stream (`Stream`,
    /// mount). ssh once missed here where exec was held: right after a
    /// daemon start a member's ssh said "the daemon holds no link" while an
    /// exec in the same second waited for the link and ran.
    pub fn holdable(&mut self) -> Option<(&str, &mut Option<filament_transport::clock::Instant>)> {
        match self {
            ReqKind::Pty { peer, hold_until, .. }
            | ReqKind::Exec { peer, hold_until, .. }
            | ReqKind::SendLink { peer, hold_until, .. }
            | ReqKind::Open { peer, hold_until, .. }
            | ReqKind::Stream { peer, hold_until, .. }
            | ReqKind::Bootstrap { peer, hold_until, .. } => Some((peer.as_str(), hold_until)),
            _ => None,
        }
    }

    /// The request's name, for labelling which control request the daemon
    /// loop is handling (the test-hooks loop budget). Exhaustive on purpose.
    pub fn kind(&self) -> &'static str {
        match self {
            ReqKind::Open { .. } => "Open",
            ReqKind::Dial { .. } => "Dial",
            ReqKind::Pty { .. } => "Pty",
            ReqKind::Stream { .. } => "Stream",
            ReqKind::Resize { .. } => "Resize",
            ReqKind::WarmPtyReason { .. } => "WarmPtyReason",
            ReqKind::Exec { .. } => "Exec",
            ReqKind::SendLink { .. } => "SendLink",
            ReqKind::Bootstrap { .. } => "Bootstrap",
            ReqKind::Ping { .. } => "Ping",
            ReqKind::RemoteLockdown { .. } => "RemoteLockdown",
            ReqKind::Reconfigure { .. } => "Reconfigure",
            ReqKind::ReloadExpose => "ReloadExpose",
            ReqKind::L3State => "L3State",
            ReqKind::Wake => "Wake",
            ReqKind::RevocationSync => "RevocationSync",
            ReqKind::AccessSync => "AccessSync",
            ReqKind::Reload => "Reload",
            ReqKind::Mount { .. } => "Mount",
            ReqKind::Unmount { .. } => "Unmount",
            ReqKind::ListMounts => "ListMounts",
            ReqKind::MountHealth { .. } => "MountHealth",
            ReqKind::CapStatus => "CapStatus",
            ReqKind::ListWarm => "ListWarm",
            ReqKind::FleetRendezvous { .. } => "FleetRendezvous",
            ReqKind::ListPending => "ListPending",
            ReqKind::ApproveRequest { .. } => "ApproveRequest",
            ReqKind::DenyRequest { .. } => "DenyRequest",
            ReqKind::Depart => "Depart",
        }
    }
}

/// A parsed request handed to the daemon's event loop, which owns the link
/// table and the per-peer muxes. The loop dispatches on `kind` and then
/// `accept()`s (bridging `sock`) or `reject()`s.
pub struct Req {
    pub kind: ReqKind,
    pub sock: ControlStream,
}

impl Req {
    /// Has the client that sent this request gone (its process closed the
    /// control connection)? THE one check before a held request is served
    /// ([`crate::conn::Conn::take_ready_held`]): a request whose client left
    /// is never sent to the peer, so a command nobody waits for never runs.
    /// Never blocks; a stream with no kernel handle to probe (an in-memory
    /// pair) never reads as gone.
    pub fn client_gone(&self) -> bool {
        self.sock.hangup_probe().is_some_and(|p| p.peer_hung_up())
    }

    /// Confirm the stream is opening; returns the socket for the bridge.
    pub async fn accept(mut self) -> ControlStream {
        let _ = self.sock.write_all(b"{\"ok\":true}\n").await;
        let _ = self.sock.flush().await;
        self.sock
    }

    /// [`Req::accept`], with facts beside `ok` (each of `extra`'s fields).
    pub async fn accept_with(mut self, extra: &Value) -> ControlStream {
        let mut v = serde_json::json!({ "ok": true });
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            for (k, x) in e {
                o.insert(k.clone(), x.clone());
            }
        }
        send_reply(&mut self.sock, &v).await;
        self.sock
    }

    /// Decline with this daemon's own no (not permitted, unknown, failed).
    /// Best-effort; the socket drops on return.
    pub async fn reject(self, err: &str) {
        self.reject_with(serde_json::json!({ "ok": false, "err": err })).await;
    }

    /// Decline because this daemon holds no usable link for the request (no
    /// warm link, no warm path, the link went unresponsive): a MISS, marked
    /// `"miss": true`, so a client that has another way (a cold dial) takes
    /// it on this answer alone and never on any other no.
    pub async fn reject_miss(self, err: &str) {
        self.reject_with(miss_reply(err)).await;
    }

    /// Decline with the peer's refusal: its words (`refused: <words>`) and the
    /// typed code and name its close frame carried, so the client never reads
    /// the code back out of the words.
    pub async fn reject_refused(self, refused: &crate::refusal::Refused) {
        let mut reply = serde_json::json!({ "ok": false, "err": format!("refused: {}", refused.reason) });
        refused.annotate(&mut reply);
        self.reject_with(reply).await;
    }

    async fn reject_with(mut self, reply: Value) {
        let line = reply.to_string();
        let _ = self.sock.write_all(line.as_bytes()).await;
        let _ = self.sock.write_all(b"\n").await;
        let _ = self.sock.flush().await;
    }

    /// Answer a synchronous request (Ping) with one JSON line, then drop the
    /// socket. For requests that report facts rather than handing off a stream.
    pub async fn reply(mut self, v: &Value) {
        send_reply(&mut self.sock, v).await;
    }
}

/// THE shape of a miss: this daemon holds no usable link for the request
/// (`"miss": true`). Sent by [`Req::reject_miss`] and to a deferred-reply
/// socket whose link never answered (`daemon_ctl::reap_warm_bootstraps`).
pub fn miss_reply(err: &str) -> Value {
    serde_json::json!({ "ok": false, "err": err, "miss": true })
}

/// Write one JSON reply line to a DEFERRED-reply socket (a `Bootstrap` request
/// whose `sock` the daemon stashed until the peer's ack arrived). Best-effort.
pub async fn send_reply(sock: &mut ControlStream, v: &Value) {
    if let Ok(mut line) = serde_json::to_vec(v) {
        line.push(b'\n');
        let _ = sock.write_all(&line).await;
        let _ = sock.flush().await;
    }
}
