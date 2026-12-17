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
    try_read, daemon_present, daemon_responds, forward_probe, serve_at, serve_read_at, read_sock_path, try_access_sync,
    try_approve_request, try_bootstrap, try_cap_status, try_deny_request, try_dial,
    try_dial_reason, try_fleet_rendezvous, try_l3_state, try_list_pending, try_list_warm,
    try_mount, try_open, try_open_reason, try_ping, try_ping_verdict, try_pty_reason, try_remote_lockdown, try_stream,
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
    ) -> std::result::Result<UnixStream, Option<tunlion_client::DaemonNo>> {
        client().try_dial_reason(peer, port).await
    }

    pub async fn try_open(peer: &str, rport: u16) -> Option<UnixStream> {
        client().try_open(peer, rport).await
    }

    pub async fn try_open_reason(
        peer: &str,
        rport: u16,
    ) -> std::result::Result<UnixStream, Option<tunlion_client::DaemonNo>> {
        client().try_open_reason(peer, rport).await
    }

    pub async fn forward_probe(peer: &str, rport: u16) -> Option<std::result::Result<(), tunlion_client::PeerRefusal>> {
        client().forward_probe(peer, rport).await
    }

    /// Carries this process's pending access ask (`access_ask::pty_ask`) as
    /// the request's `ask`, as the call did before it moved.
    /// One stream to a member over the daemon's link (see `member_stream`).
    pub async fn try_stream(peer: &str, open: &Value) -> tunlion_client::StreamOpen {
        client().try_stream(peer, open).await
    }

    pub async fn try_pty_reason(
        peer: &str, session: &str, cols: u16, rows: u16, term: &str, cmd: &str, keep: bool,
    ) -> std::result::Result<UnixStream, Option<tunlion_client::DaemonNo>> {
        let ask = crate::access_ask::pty_ask().map(|ask| ask.to_json());
        client().try_pty_reason(peer, session, cols, rows, term, cmd, keep, ask, crate::login_target::requested().as_deref()).await
    }

    pub async fn warm_pty_end_reason(session: &str) -> Option<super::WarmPtyEnd> {
        client().warm_pty_end_reason(session).await
    }

    pub async fn try_resize(session: &str, cols: u16, rows: u16) {
        client().try_resize(session, cols, rows).await
    }

    pub async fn try_bootstrap(peer: &str, ssh_port: u16, account: Option<&str>) -> Option<Value> {
        client().try_bootstrap(peer, ssh_port, account).await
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
        // The control socket is the daemon's account's alone: another local
        // account asks on the read socket (the daemon's own account's read
        // socket sits beside it; the system service's is in /run/tunlion).
        let mut s = match UnixStream::connect(control_sock_path()).await {
            Ok(s) => s,
            Err(_) => match UnixStream::connect(read_sock_path()).await {
                Ok(s) => s,
                Err(_) => UnixStream::connect(crate::platform::SYSTEM_READ_SOCKET).await.ok()?,
            },
        };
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

    /// The reply to one read-verb request: built from this process's stores by
    /// the one builder (`dispatch::read_verbs`), for both sockets.
    async fn answer_read(v: &Value) -> Value {
        match crate::dispatch::read_verbs::ReadVerb::from_wire(v) {
            None => serde_json::json!({ "ok": false, "error": "not a read verb" }),
            Some(verb) => match crate::dispatch::read_verbs::build(&verb).await {
                Ok(value) => serde_json::json!({ "ok": true, "value": value }),
                Err(e) => serde_json::json!({ "ok": false, "error": crate::exit_codes::human_message(&e) }),
            },
        }
    }

    /// Where the read-only socket lives: `$RUNTIME_DIRECTORY/read.sock` for the
    /// system service (systemd makes that directory, `/run/tunlion`, world
    /// searchable), else `read.sock` beside the control socket.
    pub fn read_sock_path() -> PathBuf {
        crate::platform::read_socket_path(&control_sock_path(), std::env::var_os("RUNTIME_DIRECTORY").as_deref())
    }

    /// The read-only socket: any local account may connect, and it answers
    /// only the read verbs (`devices`, `addr`, `status`). It holds no channel
    /// to the daemon loop, so no other op can reach it from here. The control
    /// socket stays 0600.
    pub async fn serve_read_at(path: PathBuf, ready: Option<tokio::sync::oneshot::Sender<()>>) -> Result<()> {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).map_err(|e| anyhow!("cannot bind the read socket {}: {e}", path.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
                .map_err(|e| anyhow!("cannot open the read socket {}: {e}", path.display()))?;
        }
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            tokio::spawn(async move {
                // Any local account may write here: a small bound.
                let Ok(line) = read_line(&mut sock, 4096).await else { return };
                let Ok(v) = serde_json::from_str::<Value>(&line) else { return };
                if v["op"].as_str() != Some("read") {
                    return;
                }
                let reply = answer_read(&v).await;
                let _ = sock.write_all(format!("{reply}\n").as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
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
                    // A read verb (`devices`, `addr`): built HERE, from this
                    // process's stores, the one builder every caller uses
                    // (`dispatch::read_verbs`). The daemon loop is not involved.
                    Some("read") => {
                        let reply = answer_read(&v).await;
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
                        let account = v["as"].as_str().filter(|a| tunlion_objects::account_name_ok(a)).map(str::to_string);
                        ReqKind::Pty { peer, session, cols, rows, term, cmd, ask, keep, account }
                    }
                    Some("stream") => {
                        let Some(peer) = v["peer"].as_str().filter(|s| !s.is_empty() && s.len() <= 256).map(str::to_string) else { return };
                        let open = v["open"].clone();
                        // An open frame names its type and is one small object.
                        if !open.is_object() || open["type"].as_str().is_none() || open.to_string().len() > 64 * 1024 {
                            return;
                        }
                        ReqKind::Stream { peer, open }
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
                        let account = v["as"].as_str().filter(|a| tunlion_objects::account_name_ok(a)).map(str::to_string);
                        ReqKind::Exec { peer, argv, cwd, env, tty, ask, account }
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
                        let account = v["as"].as_str().filter(|a| tunlion_objects::account_name_ok(a)).map(str::to_string);
                        ReqKind::Bootstrap { peer, ssh_port, account }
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

        /// The read socket answers a read verb to any local account (mode
        /// 0666) and nothing else: every other op is closed unanswered and
        /// never reaches the daemon (it has no channel to it).
        #[tokio::test]
        async fn the_read_socket_serves_the_read_verbs_and_refuses_every_other_op() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use std::os::unix::fs::PermissionsExt;
            let _cfg = crate::tests::scratch_config_dir("the_read_socket_serves_the_read_verbs");
            let dir = std::env::temp_dir().join(format!("tl-rd-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("read.sock");
            let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(serve_read_at(path.clone(), Some(ready_tx)));
            ready_rx.await.unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o666);
            let ask = |line: String| {
                let path = path.clone();
                async move {
                    let mut s = UnixStream::connect(&path).await.unwrap();
                    s.write_all(line.as_bytes()).await.unwrap();
                    s.write_all(b"\n").await.unwrap();
                    let mut out = String::new();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_string(&mut out)).await;
                    out
                }
            };
            let devices = ask(crate::dispatch::read_verbs::ReadVerb::Devices.wire().to_string()).await;
            // The builder's own answer (this scratch config has no identity, so it
            // says so): a reply to the verb, not a closed socket.
            assert!(devices.contains("\"ok\"") && !devices.contains("not a read verb"), "devices answered: {devices}");
            for other in [
                r#"{"op":"pty","peer":"x","session":"s"}"#,
                r#"{"op":"exec","peer":"x","argv":["id"]}"#,
                r#"{"op":"reconfigure","key":"shell-user","value":"root"}"#,
                r#"{"op":"approve-request","id":1,"allow":"shell","never":true}"#,
                r#"{"op":"exec-cap"}"#,
            ] {
                assert_eq!(ask(other.to_string()).await, "", "{other} must get no answer");
            }
            let bogus = ask(r#"{"op":"read","verb":"grants"}"#.to_string()).await;
            assert!(bogus.contains("not a read verb"), "{bogus}");
            server.abort();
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
            let server = tokio::spawn(serve_at(path.clone(), tx, Some(ready_tx)));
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
            let server = tokio::spawn(serve_at(path.clone(), tx, Some(ready_tx)));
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
            let server = tokio::spawn(serve_at(path.clone(), tx, Some(ready_tx)));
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
            let server = tokio::spawn(serve_at(path.clone(), tx, Some(ready_tx)));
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
            let server = tokio::spawn(serve_at(path.clone(), tx, Some(ready_tx)));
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
            let server = tokio::spawn(serve_at(path.clone(), tx, Some(ready_tx)));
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
    ) -> Option<std::result::Result<(), tunlion_client::PeerRefusal>> {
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
            Some(WarmPtyEnd::Reason(tunlion_client::PeerRefusal::plain("revoked")))
        );
        assert_eq!(parse_warm_pty_end(&json!({"ok": true})), None);
        assert_eq!(parse_warm_pty_end(&json!({"ok": false, "exited": true})), None);
    }
}
