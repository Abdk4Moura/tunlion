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
// The client calls live in `crates/tunlion-client`; this module keeps the
// socket path, the server and every handler, and thin wrappers so callers keep
// their `crate::ctl::try_*` names.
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

pub use tunlion_client::reuse_disabled;

/// A control-socket client for this build's socket, resolved at each connect.
fn client() -> tunlion_client::Client {
    tunlion_client::Client::resolving(control_sock_path)
}

// The request/reply TYPES moved to the peer-loop crate (issue #465); the socket
// server and every handler body stay here. Re-exported so every existing caller
// (`crate::ctl::Req`, `crate::ctl::ReqKind`, `crate::ctl::send_reply`) resolves
// to the same items it did before the move.
pub use filament_peerloop::control::{Req, ReqKind};
#[cfg(unix)]
pub use filament_peerloop::control::send_reply;

pub use tunlion_client::WarmPtyEnd;
#[cfg(test)]
use tunlion_client::parse_warm_pty_end;

#[cfg(unix)]
#[allow(unused_imports)]
pub use imp::{
    try_read, apply_socket_modes, control_access, daemon_present, daemon_responds, forward_probe, serve_at, try_access_sync,
    try_approve_request, try_bootstrap, try_cap_status, try_deny_request, try_dial,
    try_dial_reason, try_fleet_rendezvous, try_l3_state, try_list_pending, try_list_warm,
    try_mount, try_open, try_open_reason, try_ping, try_ping_verdict, try_pty_reason, try_remote_lockdown,
    try_reconfigure_to, try_reconfigure_with, try_reload, try_reload_expose, try_resize, try_revocation_sync,
    try_unmount, try_wake, try_depart, warm_pty_end_reason,
};

#[cfg(not(unix))]
#[allow(unused_imports)]
pub use stub::{
    try_read, daemon_present, daemon_responds, forward_probe, try_access_sync, try_approve_request,
    try_cap_status, try_deny_request, try_fleet_rendezvous, try_list_pending, try_list_warm,
    try_ping, try_ping_verdict, try_reconfigure_to, try_reconfigure_with, try_reload, try_remote_lockdown, try_revocation_sync, try_wake,
    try_depart,
};

// --------------------------------------------------------------- unix impl ----
#[cfg(unix)]
mod imp {
    use super::{client, control_sock_path};
    use anyhow::{anyhow, Result};
    use filament_peerloop::control::{Req, ReqKind};
    use serde_json::Value;
    use std::path::PathBuf;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::mpsc;
    use tunlion_client::read_line;
    #[cfg(test)]
    use serde_json::json;
    #[cfg(test)]
    use tokio::io::AsyncReadExt;
    #[cfg(test)]
    use tunlion_client::{try_list_warm_at, try_open_at};

    // ----------------------------------------------------------------- client -
    //
    // The client calls live in `tunlion_client::Client`, with their docs. Each
    // one here asks the client for this build's socket, resolved at connect
    // time by `control_sock_path()` exactly as before.

    pub async fn daemon_present() -> bool {
        client().daemon_present().await
    }

    pub async fn try_dial(peer: &str, port: u16) -> Option<UnixStream> {
        client().try_dial(peer, port).await
    }

    pub async fn try_dial_reason(
        peer: &str,
        port: u16,
    ) -> std::result::Result<UnixStream, Option<String>> {
        client().try_dial_reason(peer, port).await
    }

    pub async fn try_open(peer: &str, rport: u16) -> Option<UnixStream> {
        client().try_open(peer, rport).await
    }

    pub async fn try_open_reason(
        peer: &str,
        rport: u16,
    ) -> std::result::Result<UnixStream, Option<String>> {
        client().try_open_reason(peer, rport).await
    }

    pub async fn forward_probe(peer: &str, rport: u16) -> Option<std::result::Result<(), String>> {
        client().forward_probe(peer, rport).await
    }

    /// Carries this process's pending access ask (`access_ask::pty_ask`) as
    /// the request's `ask`, as the call did before it moved.
    pub async fn try_pty_reason(
        peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str, keep: bool,
    ) -> std::result::Result<UnixStream, Option<String>> {
        let ask = crate::access_ask::pty_ask().map(|ask| ask.to_json());
        client().try_pty_reason(peer, session, cols, rows, term, cmd, keep, ask).await
    }

    pub async fn warm_pty_end_reason(session: &str) -> Option<super::WarmPtyEnd> {
        client().warm_pty_end_reason(session).await
    }

    pub async fn try_resize(session: &str, cols: u16, rows: u16) {
        client().try_resize(session, cols, rows).await
    }

    pub async fn try_bootstrap(peer: &str, ssh_port: u16) -> Option<Value> {
        client().try_bootstrap(peer, ssh_port).await
    }

    pub async fn try_remote_lockdown(peer: &str, approval: Option<&Value>) -> Option<Value> {
        client().try_remote_lockdown(peer, approval).await
    }

    pub async fn try_ping(peer: &str) -> Option<Value> {
        client().try_ping(peer).await
    }

    pub async fn try_ping_verdict(peer: &str) -> Result<Value, String> {
        client().try_ping_verdict(peer).await
    }

    pub async fn try_reconfigure_to(key: &str, value: Option<&str>) -> Option<Value> {
        client().try_reconfigure_to(key, value).await
    }

    pub async fn try_reconfigure_with(key: &str, value: Option<&str>, approval: Option<&Value>) -> Option<Value> {
        client().try_reconfigure_with(key, value, approval).await
    }

    pub async fn try_reload_expose() -> Option<Value> {
        client().try_reload_expose().await
    }

    pub async fn try_l3_state() -> Option<Value> {
        client().try_l3_state().await
    }

    pub async fn try_wake() -> Option<Value> {
        client().try_wake().await
    }

    pub async fn try_depart() -> Option<Value> {
        client().try_depart().await
    }

    pub async fn try_revocation_sync() -> Option<Value> {
        client().try_revocation_sync().await
    }

    #[allow(dead_code)]
    pub async fn try_access_sync() -> Option<Value> {
        client().try_access_sync().await
    }

    pub async fn try_reload() -> Option<Value> {
        client().try_reload().await
    }

    pub async fn try_mount(peer: &str, remote: &str, local: &str, read_only: bool, auto_restore: bool, port: u16) -> Option<Value> {
        client().try_mount(peer, remote, local, read_only, auto_restore, port).await
    }

    pub async fn try_unmount(target: &str) -> Option<Value> {
        client().try_unmount(target).await
    }

    pub async fn daemon_responds(wait: std::time::Duration) -> Option<bool> {
        client().daemon_responds(wait).await
    }

    pub async fn try_cap_status() -> Option<Value> {
        client().try_cap_status().await
    }

    /// Ask the running daemon for a read verb. `None` only when no daemon
    /// answers the socket (the caller then builds the answer itself); a daemon
    /// that answers wrongly, refuses, or goes silent is an error, never a
    /// reason to read the stores behind its back.
    pub async fn try_read(verb: &crate::dispatch::read_verbs::ReadVerb) -> Option<Result<Value>> {
        use tokio::io::AsyncWriteExt;
        let mut s = UnixStream::connect(control_sock_path()).await.ok()?;
        let mut line = verb.wire().to_string();
        line.push('\n');
        let sent = async {
            s.write_all(line.as_bytes()).await?;
            s.flush().await
        }
        .await;
        if sent.is_err() {
            return Some(Err(anyhow!("the daemon closed the control socket before it was asked")));
        }
        let reply = tokio::time::timeout(std::time::Duration::from_secs(30), tunlion_client::read_line(&mut s, 32 * 1024 * 1024)).await;
        let line = match reply {
            Ok(Ok(l)) => l,
            _ => return Some(Err(anyhow!("the daemon did not answer the read request"))),
        };
        let v: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => return Some(Err(anyhow!("the daemon's answer was not understood"))),
        };
        if v["ok"].as_bool() == Some(true) {
            return Some(Ok(v["value"].clone()));
        }
        let why = v["error"].as_str().unwrap_or("the daemon refused the read request").to_string();
        Some(Err(crate::exit_codes::err(crate::exit_codes::classify_text(&why), why)))
    }

    pub async fn try_list_pending() -> Option<Value> {
        client().try_list_pending().await
    }

    pub async fn try_list_warm() -> Option<Value> {
        client().try_list_warm().await
    }

    pub async fn try_fleet_rendezvous(name: &str) -> Option<String> {
        client().try_fleet_rendezvous(name).await
    }

    pub async fn try_approve_request(id: u64, allow: &str, expires: Option<u64>) -> Option<Value> {
        client().try_approve_request(id, allow, expires).await
    }

    pub async fn try_deny_request(id: u64) -> Option<Value> {
        client().try_deny_request(id).await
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
        serve_with(path, tx, ready, std::sync::Arc::new(callers_here)).await
    }

    /// The accounts the control socket answers, read at EVERY connection so a
    /// change to the `reader` setting is live: the daemon's own account (and
    /// root) and, when one is set, the read-only reader.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Callers {
        pub service_uid: u32,
        pub reader_uid: Option<u32>,
    }

    pub fn callers_here() -> Callers {
        Callers {
            // SAFETY: geteuid has no preconditions and cannot fail.
            service_uid: unsafe { libc::geteuid() },
            reader_uid: crate::settings::get_str("reader", None).and_then(|n| crate::platform::uid_of_account(&n)),
        }
    }

    /// The queries a reader may make: they change nothing. Every other op
    /// changes something (opens, runs, sends, mounts, approves, reconfigures).
    pub const READ_OPS: &[&str] = &["exec-cap", "cap-status", "list-warm", "list-pending", "list-mounts", "l3-state", "read"];

    /// THE decision on who may use the control socket, made from the peer's
    /// credentials (SO_PEERCRED) and never from anything the client says. The
    /// file modes only decide who can reach the socket; this decides what they
    /// may do. Root and the daemon's own account may do everything; the
    /// reader, exactly the read queries; anyone else nothing. The refusal
    /// carries its reason. Pure.
    pub fn control_access(peer_uid: Option<u32>, who: &Callers, op: &str) -> std::result::Result<(), String> {
        let Some(uid) = peer_uid else {
            return Err("not permitted: the caller's account could not be read".into());
        };
        if uid == 0 || uid == who.service_uid {
            return Ok(());
        }
        if who.reader_uid == Some(uid) {
            return if READ_OPS.contains(&op) {
                Ok(())
            } else {
                Err(format!("reader access is read-only: '{op}' changes things, which only the account that runs the service is allowed to do"))
            };
        }
        Err("not permitted: this control socket answers only the account that runs tunlion".into())
    }

    /// The same decision for connecting at all (no op yet): everyone
    /// `control_access` can ever allow something to.
    pub fn may_connect(peer_uid: Option<u32>, who: &Callers) -> bool {
        control_access(peer_uid, who, READ_OPS[0]).is_ok()
    }

    /// The modes that let the reader reach the socket, and ONLY the reader's
    /// decision above lets it do anything: a directory others may traverse and
    /// a socket others may connect to while a reader is set; private (0700,
    /// 0600) otherwise. Called at bind and whenever `reader` changes.
    pub fn apply_socket_modes(path: &std::path::Path, reader_set: bool) {
        use std::os::unix::fs::PermissionsExt;
        let (dir_mode, sock_mode) = if reader_set { (0o711, 0o666) } else { (0o700, 0o600) };
        if let Some(dir) = path.parent() {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dir_mode));
        }
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(sock_mode));
    }

    pub async fn serve_with(
        path: PathBuf,
        tx: mpsc::UnboundedSender<Req>,
        ready: Option<tokio::sync::oneshot::Sender<()>>,
        callers: std::sync::Arc<dyn Fn() -> Callers + Send + Sync>,
    ) -> Result<()> {
        // A private directory (0700, ours, not writable by anyone else) before
        // anything is bound in it: the short fallback lives under /tmp.
        crate::platform::prepare_socket_dir(&path)
            .map_err(|e| anyhow!("cannot prepare the control socket directory for {}: {e}", path.display()))?;
        let _ = std::fs::remove_file(&path); // clear a stale leftover
        let listener = UnixListener::bind(&path)
            .map_err(|e| anyhow!("cannot bind the control socket {} ({} bytes): {e}", path.display(), path.as_os_str().len()))?;
        apply_socket_modes(&path, callers().reader_uid.is_some());
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
        crate::ui::trace(&format!("tunlion: control socket at {}", path.display()));
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            // Who is on the other end, from the kernel (SO_PEERCRED).
            let peer_uid = sock.peer_cred().ok().map(|c| c.uid());
            let who = callers();
            if !may_connect(peer_uid, &who) {
                let why = control_access(peer_uid, &who, "").err().unwrap_or_default();
                let _ = sock.write_all(format!("{}\n", serde_json::json!({ "ok": false, "error": why })).as_bytes()).await;
                continue;
            }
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
                if let Err(why) = control_access(peer_uid, &who, v["op"].as_str().unwrap_or("")) {
                    let _ = sock.write_all(format!("{}\n", serde_json::json!({ "ok": false, "error": why })).as_bytes()).await;
                    let _ = sock.flush().await;
                    return;
                }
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
                    // A read verb (`devices`, `addr`): built HERE, from this
                    // process's stores, the one builder every caller uses
                    // (`dispatch::read_verbs`). The daemon loop is not involved.
                    Some("read") => {
                        let reply = match crate::dispatch::read_verbs::ReadVerb::from_wire(&v) {
                            None => serde_json::json!({ "ok": false, "error": "not a read verb" }),
                            Some(verb) => match crate::dispatch::read_verbs::build(&verb).await {
                                Ok(value) => serde_json::json!({ "ok": true, "value": value }),
                                Err(e) => serde_json::json!({ "ok": false, "error": crate::exit_codes::human_message(&e) }),
                            },
                        };
                        let _ = sock.write_all(format!("{reply}\n").as_bytes()).await;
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

        /// The account running the test, as the service account, no reader:
        /// the hermetic stand-in for `callers_here` (which reads the config).
        fn as_me() -> std::sync::Arc<dyn Fn() -> Callers + Send + Sync> {
            std::sync::Arc::new(|| Callers { service_uid: unsafe { libc::geteuid() }, reader_uid: None })
        }

        fn who(service: u32, reader: Option<u32>) -> Callers {
            Callers { service_uid: service, reader_uid: reader }
        }

        /// The one decision: root and the service account do everything, the
        /// reader exactly the read queries (a mutating op is refused WITH its
        /// reason), anyone else nothing, and an unreadable credential is
        /// refused.
        #[test]
        fn control_access_is_the_one_decision() {
            let w = who(1000, Some(1001));
            for op in ["exec", "reconfigure", "list-warm", "approve-request"] {
                assert!(control_access(Some(0), &w, op).is_ok(), "root: {op}");
                assert!(control_access(Some(1000), &w, op).is_ok(), "service: {op}");
            }
            for op in READ_OPS {
                assert!(control_access(Some(1001), &w, op).is_ok(), "reader reads {op}");
            }
            for op in ["exec", "pty", "open", "reconfigure", "approve-request", "mount", "send-link", "depart", "bogus"] {
                let why = control_access(Some(1001), &w, op).unwrap_err();
                assert!(why.contains("read-only"), "reader {op}: {why}");
            }
            assert!(control_access(Some(1002), &w, "list-warm").is_err(), "a third account reads nothing");
            assert!(!may_connect(Some(1002), &w));
            assert!(may_connect(Some(1001), &w));
            assert!(control_access(None, &w, "list-warm").is_err(), "no credential, no access");
            // With no reader set, the reader's uid is just another account.
            assert!(control_access(Some(1001), &who(1000, None), "list-warm").is_err());
        }

        /// No read op is a mutating one: a request that parses to something
        /// other than a passive snapshot must never be listed as a read.
        #[test]
        fn every_read_op_is_a_snapshot_the_daemon_answers_without_changing_anything() {
            for op in READ_OPS {
                assert!(
                    ["exec-cap", "cap-status", "list-warm", "list-pending", "list-mounts", "l3-state", "read"].contains(op),
                    "{op} is not a known passive query"
                );
            }
        }

        /// Through the real socket, on the credentials the kernel gives: this
        /// test process is the "reader" (the service account is another uid),
        /// so a read query reaches the daemon loop, a mutating op is refused
        /// with the reason, and once the reader is unset the connection
        /// itself is refused: live, with no restart.
        #[tokio::test]
        async fn the_reader_reads_is_refused_what_changes_things_and_loses_access_live() {
            let dir = format!("/tmp/filament-ctl-reader-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            let me = unsafe { libc::geteuid() };
            let current = std::sync::Arc::new(std::sync::Mutex::new(who(me.wrapping_add(1), Some(me))));
            let c = current.clone();
            let (tx, mut rx) = mpsc::unbounded_channel::<Req>();
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_with(path.clone(), tx, Some(ready_tx), std::sync::Arc::new(move || *c.lock().unwrap())));
            ready_rx.await.expect("ctl listener ready");

            // A read reaches the daemon.
            let p = path.clone();
            let read = tokio::spawn(async move { try_list_warm_at(&p).await });
            let req = rx.recv().await.expect("the reader's read reached the loop");
            assert!(matches!(&req.kind, ReqKind::ListWarm));
            req.reply(&json!({ "ok": true, "links": [] })).await;
            assert!(read.await.unwrap().is_some());

            // A change is refused with its reason and never reaches the loop.
            let mut s = UnixStream::connect(&path).await.unwrap();
            s.write_all(b"{\"op\":\"reconfigure\",\"key\":\"lockdown\",\"value\":\"on\"}\n").await.unwrap();
            s.flush().await.unwrap();
            let reply: Value = serde_json::from_str(&read_line(&mut s, 4096).await.unwrap()).unwrap();
            assert_eq!(reply["ok"], false);
            assert!(reply["error"].as_str().unwrap().contains("read-only"), "{reply}");
            assert!(tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await.is_err());

            // Unset: no reader, and the next connection is refused.
            *current.lock().unwrap() = who(me.wrapping_add(1), None);
            let mut s = UnixStream::connect(&path).await.unwrap();
            let _ = s.write_all(b"{\"op\":\"list-warm\"}\n").await;
            let reply: Value = serde_json::from_str(&read_line(&mut s, 4096).await.unwrap()).unwrap();
            assert_eq!(reply["ok"], false);
            assert!(reply["error"].as_str().unwrap().contains("not permitted"), "{reply}");
            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// Modes only decide who can reach the socket: a reader set opens the
        /// directory to traversal and the socket to connecting; unset closes
        /// both.
        #[test]
        fn the_socket_modes_follow_the_reader_setting() {
            use std::os::unix::fs::PermissionsExt;
            let dir = format!("/tmp/filament-ctl-modes-{}", std::process::id());
            std::fs::create_dir_all(&dir).unwrap();
            let path = PathBuf::from(&dir).join("control.sock");
            std::fs::write(&path, b"").unwrap();
            let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            apply_socket_modes(&path, true);
            assert_eq!((mode(std::path::Path::new(&dir)), mode(&path)), (0o711, 0o666));
            apply_socket_modes(&path, false);
            assert_eq!((mode(std::path::Path::new(&dir)), mode(&path)), (0o700, 0o600));
            let _ = std::fs::remove_dir_all(&dir);
        }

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
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_with(path.clone(), tx, Some(ready_tx), as_me()));
            ready_rx.await.expect("ctl listener ready");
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
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_with(path.clone(), tx, Some(ready_tx), as_me()));
            ready_rx.await.expect("ctl listener ready");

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
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_with(path.clone(), tx, Some(ready_tx), as_me()));
            ready_rx.await.expect("ctl listener ready");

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
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_with(path.clone(), tx, Some(ready_tx), as_me()));
            ready_rx.await.expect("ctl listener ready");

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
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_with(path.clone(), tx, Some(ready_tx), as_me()));
            ready_rx.await.expect("ctl listener ready");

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
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_with(path.clone(), tx, Some(ready_tx), as_me()));
            ready_rx.await.expect("ctl listener ready");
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
    use super::client;
    use serde_json::Value;
    // `Req` (uninhabited on this platform) now comes from the peer-loop crate;
    // see the re-export at the top of this file. The no-daemon answers each
    // call gives here live in `tunlion_client`'s stub.

    /// No control socket on this platform: no daemon answers, so the caller
    /// builds the answer itself.
    pub async fn try_read(_verb: &crate::dispatch::read_verbs::ReadVerb) -> Option<anyhow::Result<Value>> {
        None
    }

    pub async fn try_revocation_sync() -> Option<Value> {
        client().try_revocation_sync().await
    }

    #[allow(dead_code)]
    pub async fn try_access_sync() -> Option<Value> {
        client().try_access_sync().await
    }

    pub async fn try_depart() -> Option<Value> {
        client().try_depart().await
    }

    pub async fn try_reload() -> Option<Value> {
        client().try_reload().await
    }

    pub async fn warm_pty_end_reason(session: &str) -> Option<super::WarmPtyEnd> {
        client().warm_pty_end_reason(session).await
    }

    pub async fn try_ping(peer: &str) -> Option<Value> {
        client().try_ping(peer).await
    }

    pub async fn try_remote_lockdown(peer: &str, approval: Option<&serde_json::Value>) -> Option<Value> {
        client().try_remote_lockdown(peer, approval).await
    }

    pub async fn try_ping_verdict(peer: &str) -> Result<Value, String> {
        client().try_ping_verdict(peer).await
    }

    pub async fn try_wake() -> Option<Value> {
        client().try_wake().await
    }

    pub async fn try_cap_status() -> Option<Value> {
        client().try_cap_status().await
    }

    pub async fn try_list_pending() -> Option<Value> {
        client().try_list_pending().await
    }

    pub async fn daemon_present() -> bool {
        client().daemon_present().await
    }

    pub async fn daemon_responds(wait: std::time::Duration) -> Option<bool> {
        client().daemon_responds(wait).await
    }

    pub async fn try_reconfigure_to(key: &str, value: Option<&str>) -> Option<Value> {
        client().try_reconfigure_to(key, value).await
    }

    pub async fn try_reconfigure_with(
        key: &str,
        value: Option<&str>,
        approval: Option<&serde_json::Value>,
    ) -> Option<Value> {
        client().try_reconfigure_with(key, value, approval).await
    }

    pub async fn try_fleet_rendezvous(name: &str) -> Option<String> {
        client().try_fleet_rendezvous(name).await
    }

    pub async fn try_list_warm() -> Option<Value> {
        client().try_list_warm().await
    }

    pub async fn forward_probe(
        peer: &str,
        rport: u16,
    ) -> Option<std::result::Result<(), String>> {
        client().forward_probe(peer, rport).await
    }

    /// The signature must track the `#[cfg(unix)]` one above, including the
    /// bounded-grant arguments, or this target stops compiling the moment a
    /// caller passes them.
    pub async fn try_approve_request(id: u64, allow: &str, expires: Option<u64>) -> Option<Value> {
        client().try_approve_request(id, allow, expires).await
    }

    pub async fn try_deny_request(id: u64) -> Option<Value> {
        client().try_deny_request(id).await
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
