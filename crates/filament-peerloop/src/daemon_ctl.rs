//! Daemon control-socket work that does not need the CLI's stream server.
//!
//! Part of `cli/src/daemon_ctl.rs` (issue #465 slice 3). What moved here is the
//! half of the control surface whose inputs are already crate-owned: the reach
//! liveness probes, `sshd_listening`, the warm `Ping` and `ListWarm` replies,
//! and the deferred `Bootstrap` reply sockets. Each takes the crate's `Conn`
//! and `control::Req` (the reach ping also takes the calling invocation's
//! `LivenessProbes`) and returns a control-worded answer; the terminal is
//! reached through `Conn::log`, which is the injected `LogSink`.
//!
//! What stayed in the CLI, and why: `handle_warm_req` and the `Open`/`Pty`/
//! `Resize` warm handlers carry `l2::Mux`, and the mount handlers carry the
//! CLI's persistent mount store and spawn sshfs. Neither `l2` nor `mount` is in
//! this crate, and neither is host-bound in the sense the host traits describe,
//! so the honest split is to leave those handlers next to the modules they use
//! rather than drag a 7,000-line tunnel implementation in behind them. The CLI
//! file keeps them and re-exports the items below, so every daemon call site
//! still resolves under `crate::daemon_ctl::`.

use crate::link_manager::liveness::{carries, writable};
use crate::conn::{warm_link_for, Conn};
use crate::control;
use filament_transport::net;
use serde_json::{json, Value};
use std::collections::HashMap;
use filament_transport::clock::Instant;
use std::time::Duration;

/// Is something listening on this host's own loopback `port` - i.e. an sshd a
/// `tunlion ssh` initiator could actually reach? A fast connect probe: a
/// successful connect means a listener (we close it at once); refused/timeout
/// means nothing is there. Reported in the shell-bootstrap ack so the initiator
/// fails fast with a clear message instead of ssh hanging on a dead port.
pub async fn sshd_listening(port: u16) -> bool {
    // Probe localhost first (covers the common case: sshd bound to localhost or
    // all interfaces). Then also try ::1 for dual-stack daemons that only bind
    // IPv6 localhost.
    let addrs: [(&str, std::net::SocketAddr); 2] = [
        ("127.0.0.1", (std::net::Ipv4Addr::LOCALHOST, port).into()),
        ("[::1]", (std::net::Ipv6Addr::LOCALHOST, port).into()),
    ];
    let rt = tokio::runtime::Handle::current();
    for (_label, addr) in addrs {
        let ok = rt
            .spawn_blocking(move || {
                std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(400))
                    .is_ok()
            })
            .await
            .unwrap_or(false);
        if ok {
            return true;
        }
    }
    false
}

/// What a warm `Ping` reply says about the held link. Every reader of that
/// reply (`tunlion reach`, the Core library) reads it through
/// [`warm_reach`], so they cannot disagree about a relayed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmReach {
    /// The link's own state (its route label, or the ICE pair's relayed
    /// flag), not a guess from the address.
    pub relayed: bool,
    pub route: String,
    pub addr: Option<String>,
    pub rtt_ms: Option<u64>,
}

/// Read a warm `Ping` reply (one whose `ok` is true). Pure.
pub fn warm_reach(v: &Value) -> WarmReach {
    let route = v["route"].as_str().unwrap_or("?").to_string();
    let path = &v["path"];
    WarmReach {
        relayed: crate::route_kind::RouteKind::is_relay(&route) || path["relay"].as_bool().unwrap_or(false),
        route,
        addr: path["remote"]
            .as_str()
            .or_else(|| v["remote_addr"].as_str())
            .map(str::to_string),
        rtt_ms: v["rtt_ms"].as_u64(),
    }
}

/// Answer a `tunlion reach`: report the daemon's warm link to `peer` (route,
/// remote address, RTT, verified name). Synchronous - every fact is local (quinn
/// already measured the RTT/addr; the route is the link's own label/ICE state), so
/// nothing is awaited from the peer and the F8 event-loop rule is not in play. A
/// miss `reject`s so the client falls back to a cold establish-probe.
///
/// `probes` is the calling invocation's registry; the pong is routed back to it
/// by the same receive loop, never through process-wide state.
pub async fn handle_warm_ping(conn: &Conn, req: control::Req) {
    let control::ReqKind::Ping { peer } = &req.kind else {
        return;
    };
    let peer = peer.clone();
    let Some((pid, t)) = warm_link_for(conn, &peer) else {
        req.reject_miss("no warm link").await;
        return;
    };
    // WARM-HOLD: ping succeeded, mark peer as warm (note: we can't call
    // note_warm_use here because conn is &Conn; the warm-hold tick will
    // connect to this peer on the next cycle if it drops)
    let link = conn.link(&pid);
    let direct = link.map(|l| l.direct).unwrap_or(false);
    // The route and the path detail are read in the task below, not here:
    // each is a bounded read of the ICE agent (up to PC_OP_INLINE_BUDGET),
    // and the event loop only takes what they need.
    let facts = link.map(RouteFacts::of);
    // Path detail: name the interface the link's local end sits on, classify the
    // remote address, and (for webrtc) report the candidate types + whether the
    // path is relayed. The daemon holds the link AND runs on the same box as the
    // ping client, so it resolves local-ip -> interface locally; ping.rs just
    // renders the fields. This is the data that answers "is it the tailnet?"
    // (e.g. local 100.x on a tailscale0 iface) instead of inferring it.
    let peer_ref = link.and_then(|l| l.peer.clone());
    let mut reply = json!({
        "ok": true,
        "warm": true,
        "direct": direct,
        "route": net::ROUTE_UNKNOWN,
        "remote_addr": t.remote_addr().map(|a| a.to_string()),
        "rtt_ms": t.rtt_ms(),
        "verified": link.and_then(|l| l.verified_name.clone()),
        "path": Value::Null,
        // Why the link rides the relay when the cause is known
        // (`relay_cause::relay_cause`); `reach` says it for a relayed route.
        "relay_cause": conn.direct.relay_causes.lock().unwrap_or_else(|p| p.into_inner()).get(&pid).copied(),
    });
    // The far end's answer is the registry's: `warm_link_for` placed this
    // request only on a link at the Up verdict (the peer daemon answered a
    // heartbeat within the window, and its transport acks only while its
    // loop makes progress). Nothing is probed here; a second probe of its
    // own was a second opinion on one link.
    let verdict = conn.link_liveness(&pid);
    tokio::spawn(async move {
        if let Some(f) = facts {
            reply["route"] = json!(link_route(f).await);
        }
        reply["path"] = net::describe_path(t.as_ref(), peer_ref.as_deref()).await.to_json();
        reply["alive_ms"] = json!(verdict.rtt_ms());
        req.reply(&reply).await;
    });
}

/// Ask the owner's own device `peer` for a lockdown-off challenge, or send it
/// the owner's approval, and answer with its reply. Only over a link to a
/// proven same-owner sibling; the reply is awaited off the event loop.
pub async fn handle_remote_lockdown(conn: &Conn, req: control::Req) {
    use crate::lockdown_remote as lr;
    let control::ReqKind::RemoteLockdown { peer, approval } = &req.kind else {
        return;
    };
    let (peer, approval) = (peer.clone(), approval.clone());
    let Some((pid, t)) = warm_link_for(conn, &peer) else {
        req.reject(&format!("no link to '{peer}' now; is it up?")).await;
        return;
    };
    if !conn.link(&pid).is_some_and(|l| l.fleet_admitted()) {
        req.reject(&format!("'{peer}' is not one of your own devices")).await;
        return;
    }
    let (kind, answer_kind) = match &approval {
        None => (lr::CHALLENGE_REQ, lr::CHALLENGE),
        Some(_) => (lr::OFF, lr::OFF_RESULT),
    };
    // Each request has its own id; only the answer that echoes it, on this
    // link, completes it.
    let Some(id) = lr::new_id() else {
        req.reject("this device could not draw a random request id").await;
        return;
    };
    let frame = lr::request(kind, &id, approval.as_ref());
    // The key this link proved: a challenge must name it, so a sibling cannot
    // relay another device's challenge for the owner to sign, and a result
    // must name it with lockdown off, or it is no success.
    let proven = lockdown_requester_key(conn.link(&pid));
    let answer = lr::expect(&pid, answer_kind, &id);
    if t.send_control(&frame).await.is_err() {
        lr::give_up(&pid, answer_kind, &id);
        req.reject(&format!("the link to '{peer}' closed")).await;
        return;
    }
    tokio::spawn(async move {
        let got = tokio::time::timeout(Duration::from_secs(5), answer).await;
        let Ok(Ok(v)) = got else {
            lr::give_up(&pid, answer_kind, &id);
            req.reject(&format!("'{peer}' did not answer")).await;
            return;
        };
        req.reply(&remote_lockdown_reply(answer_kind, &v, proven)).await;
    });
}

/// The reply to the CLI for a sibling's answer `v`. `ok` is this daemon's
/// own finding, never copied from the answer: a challenge that names the
/// proven key, or a result that names it with lockdown off. Pure.
/// The key a remote-lockdown challenge may name: the one the link PROVED by
/// possession. A link that only claims a key (an inferred or lost proof) names
/// none, so a sibling cannot relay another device's challenge for the owner to
/// sign. Pure.
pub fn lockdown_requester_key(link: Option<&crate::conn::Link>) -> Option<[u8; 32]> {
    link.and_then(|l| l.proved_key())
}

pub fn remote_lockdown_reply(kind: &str, v: &Value, proven: Option<[u8; 32]>) -> Value {
    use crate::lockdown_remote as lr;
    let checked = if let Some(why) = v["refused"].as_str() {
        Err(why.to_string())
    } else if kind == lr::CHALLENGE {
        lr::check_named(v, proven)
    } else {
        lr::check_off(v, proven)
    };
    match checked {
        Err(why) => json!({ "ok": false, "refused": why }),
        Ok(()) if kind == lr::CHALLENGE => json!({
            "ok": true,
            "nonce": v["nonce"],
            "device": v["device"],
            "link_device": proven.map(hex::encode),
        }),
        Ok(()) => json!({ "ok": true, "device": v["device"], "lockdown": false }),
    }
}

/// The route word for a link, the same in every daemon reply that carries
/// one (`reach`, `list-warm`, a warm send). A direct QUIC link has its own
/// label; a WebRTC link's path is whatever its selected ICE pair is, which is
/// "direct over <iface>" unless TURN carries it (#944: `list-warm` called
/// every link that was not direct QUIC "relay"). A pair that cannot be read
/// right now is "unknown": saying "relay" for it warned about a relay that
/// may not be there, and saying anything direct would claim what nobody saw.
///
/// Reading the pair can wait up to `PC_OP_INLINE_BUDGET`, so a caller that
/// answers several links runs this off the event loop (`handle_list_warm`).
pub async fn link_route(route: RouteFacts) -> String {
    let ice = match (route.peer, route.direct) {
        (Some(p), false) => p.route().await,
        _ => None,
    };
    route_label(route.direct, &route.direct_route, route.remote, ice)
}

/// What [`link_route`] needs from a link, owned, so it can be read in a task.
pub struct RouteFacts {
    pub direct: bool,
    pub direct_route: String,
    pub peer: Option<std::sync::Arc<net::Peer>>,
    /// The direct transport's remote address, when it has one.
    pub remote: Option<std::net::SocketAddr>,
}

impl RouteFacts {
    pub fn of(link: &crate::conn::Link) -> Self {
        RouteFacts {
            direct: link.direct,
            direct_route: link.direct_route.clone(),
            peer: link.peer.clone(),
            remote: link.transport.as_ref().and_then(|t| t.remote_addr()),
        }
    }
}

/// The route label of a direct transport, by where its far end is. A link
/// the LAN transport carries (`lan`: met by local discovery, or dialled at a
/// remembered LAN address and port) is on the local network only when its
/// far end is a local-network address (`net::is_private_addr`). Dialled at a
/// public address, it crossed the internet: it is direct, not "local
/// network" (a phone-tethered Mac reached from a public VPS through the LAN
/// port read "lan" in `reach`, "local network" in the window and "online on
/// the LAN" in `devices`). The transport keeps its own `direct_route` for
/// the link logic; only the label follows the address. Pure.
pub fn direct_label(direct_route: &str, remote: Option<std::net::SocketAddr>) -> &str {
    match remote {
        Some(r) if direct_route == filament_transport::lan::ROUTE_LAN && !net::is_private_addr(&r.ip().to_string()) => "direct-quic",
        _ => direct_route,
    }
}

/// [`link_route`]'s decision. Pure.
pub fn route_label(direct: bool, direct_route: &str, remote: Option<std::net::SocketAddr>, ice: Option<String>) -> String {
    if direct {
        direct_label(direct_route, remote).to_string()
    } else {
        ice.unwrap_or_else(|| net::ROUTE_UNKNOWN.to_string())
    }
}

/// Return only links the daemon already holds. This is deliberately passive:
/// devices listing must never establish, ping, or otherwise wake a peer.
/// Reading a link's selected ICE pair is local state, not a peer round trip,
/// but it is bounded, not instant, so the routes are read and the reply sent
/// from a task: the event loop only takes the snapshot.
/// `view`: the host's answers about this device's access store for the
/// command that asked (the CLI's `daemon_view`), computed off the event loop
/// beside the route reads and sent as `view`; `None` sends none.
pub async fn handle_list_warm(conn: &Conn, req: control::Req, view: Option<ListWarmView>) {
    let mut held: Vec<(Value, RouteFacts)> = Vec::new();
    for (pid, link) in conn.links.iter() {
        let entry = (|| {
            let key = crate::access_gate::peer_device_key(link);
            let name = proven_peer(conn, pid, link)?.name;
            let transport = link.transport.as_ref()?;
            let verdict = conn.link_liveness(pid);
            Some(json!({
                "name": &name,
                "warm": true,
                "direct": link.direct,
                "remote_addr": transport.remote_addr().map(|a| a.to_string()),
                "state": "up",
                "rtt_ms": verdict.rtt_ms(),
                "verified": &name,
                // The device key the link authenticated (64 hex), or null.
                "key": key.map(hex::encode),
                // For a link listed by its key name: the name the peer's own
                // presence announced for itself. A claim about itself, for
                // display only, never a name to address it by.
                "said": said_name(link.verified_name.as_deref(), &link.info, &link.name),
                // Admitted as one of this owner's own devices by a verified
                // fleet hello (never for another owner's device in the mesh).
                "fleet": link.fleet_admitted(),
                "path": Value::Null,
                "pid": pid,
                // Why the link rides the relay when the cause is known
                // (`relay_cause::relay_cause`); read only for a relayed route.
                "relay_cause": conn.direct.relay_causes.lock().unwrap_or_else(|p| p.into_inner()).get(pid).copied(),
                // Overwritten by the read below; kept if that read fails.
                "route": net::ROUTE_UNKNOWN,
            }))
        })();
        if let Some(entry) = entry {
            held.push((entry, RouteFacts::of(link)));
        }
    }
    let refused = conn.refused_json();
    // Sibling states only over links that are still admitted siblings: what a
    // link said goes with it.
    let siblings: std::collections::HashSet<String> =
        conn.links.iter().filter(|(_, l)| l.fleet_admitted()).map(|(pid, _)| pid.clone()).collect();
    // Read concurrently, so the reply waits one budget at most, not one per
    // link (the client gives up after a second).
    tokio::spawn(async move {
        let (mut links, facts): (Vec<Value>, Vec<RouteFacts>) = held.into_iter().unzip();
        // Store work: on a blocking thread, never the event loop or a worker
        // the transports run on.
        let view = view.map(tokio::task::spawn_blocking);
        let mut reads = tokio::task::JoinSet::new();
        for (i, f) in facts.into_iter().enumerate() {
            reads.spawn(async move { (i, link_route(f).await) });
        }
        while let Some(read) = reads.join_next().await {
            if let Ok((i, route)) = read {
                links[i]["route"] = json!(route);
            }
        }
        // What each of the owner's own devices last said of its lockdown:
        // information for `tunlion devices`, never an access decision.
        let sibling_lockdown = crate::lockdown_remote::states(|pid| siblings.contains(pid));
        // Diagnostics: inbound opens whose sid was in this end's half (a link
        // whose two ends did not take opposite sid roles). Accepted, counted.
        let our_half_sid_opens = crate::l2::our_half_sid_opens();
        let mut reply = json!({
            "ok": true,
            "links": links,
            "refused": refused,
            "sibling_lockdown": sibling_lockdown,
            "our_half_sid_opens": our_half_sid_opens,
        });
        if let Some(view) = view {
            if let Ok(Some(v)) = view.await {
                reply["view"] = v;
            }
        }
        req.reply(&reply).await;
    });
}

/// What a host answers about this device's access store with `list-warm`.
pub type ListWarmView = Box<dyn FnOnce() -> Option<Value> + Send + 'static>;

/// The name `list-warm` lists a link under: the petname a link PROVED,
/// whether by pair proof (`trusted`, which may hold no device key) or by
/// any other proof bound to an authenticated device key (a verified fleet
/// hello, enrolment, a proven certificate): never gated on a pair secret
/// alone. Else, for a link that proved no name, the key name of the device
/// key it authenticated (a key-joined device met on an access channel). A
/// name the peer merely claims for itself never lists: `verified` is set
/// only by a proof for this peer key, and `key` only by an authenticated
/// one. A link with neither is not listed. Pure.
pub fn listed_link_name(
    verified: Option<&str>,
    trusted: bool,
    key: Option<&[u8; 32]>,
) -> Option<String> {
    match (verified, key) {
        (Some(n), _) if trusted => Some(n.to_string()),
        (Some(n), Some(_)) => Some(n.to_string()),
        (None, Some(k)) => Some(crate::device_ref::DeviceRef::for_key(k, None).key_name),
        _ => None,
    }
}

/// Link `pid` as a proven peer: listed under a proved name or an
/// authenticated key ([`listed_link_name`]) and answering. `devices` renders
/// "online" from these, so a link counts only at the manager's Up verdict,
/// the one `link_answers` decision reach and exec place by; an open
/// transport alone proves nothing. None for any other link.
pub fn proven_peer(conn: &Conn, pid: &str, link: &crate::conn::Link) -> Option<crate::conn::ProvenPeer> {
    let key = crate::access_gate::peer_device_key(link);
    let name = listed_link_name(link.verified_name.as_deref(), link.trusted, key.as_ref())?;
    if !conn.link_answers(pid) {
        return None;
    }
    Some(crate::conn::ProvenPeer {
        name,
        key: key.map(hex::encode),
        install: link.uid.as_deref().and_then(crate::conn::install_of_uid).map(str::to_string),
        generation: Some(link.generation),
    })
}

/// Every proven link held now ([`proven_peer`]).
pub fn proven_peers(conn: &Conn) -> Vec<crate::conn::ProvenPeer> {
    conn.links.iter().filter_map(|(pid, link)| proven_peer(conn, pid, link)).collect()
}

/// The name a link listed by its key name says it has: its presence name
/// (the roster entry it was met by, else the link's own), or null for a link
/// that proved a name. Display only. Pure.
pub fn said_name(verified: Option<&str>, info: &Value, name: &str) -> Value {
    if verified.is_some() {
        return Value::Null;
    }
    let n = info["name"].as_str().unwrap_or(name).trim();
    if n.is_empty() { Value::Null } else { json!(n) }
}

/// Deferred ssh-bootstrap replies, keyed by the peer's link pid. A `Bootstrap`
/// request can't be answered inline: the daemon sends `shell-bootstrap` over the
/// warm link and the peer's `shell-bootstrap-ack` arrives LATER via this same
/// event loop, so blocking here would deadlock. We stash the reply socket (with a
/// deadline) and complete it from the `shell-bootstrap-ack`/`-deny` control arms,
/// or reap it on timeout. A `Vec` per pid handles concurrent ssh to one peer (the
/// ack is identical, so every waiter gets the same answer).
pub type PendingBootstraps = HashMap<String, Vec<(control::ControlStream, filament_transport::clock::Instant)>>;

/// DEBUG: dump every link's warm-reuse eligibility so a miss-despite-a-live-link
/// is diagnosable (visible at `-v` / TUNLION_LOG=debug only).
pub fn log_warm_miss(conn: &Conn, peer: &str) {
    for (p, l) in conn.links.iter() {
        conn.log.debug(&format!(
            "warm-miss '{peer}': pid={p} name={:?} verified={:?} key={:?} trusted={} daemon={} has_transport={} verdict={:?} direct={}",
            l.name,
            l.verified_name,
            crate::access_gate::peer_device_key(l).map(|k| crate::device_ref::DeviceRef::for_key(&k, None).key_name),
            l.trusted,
            l.peer_daemon,
            l.transport.is_some(),
            conn.link_liveness(p),
            l.direct,
        ));
    }
}

/// Warm-reuse the ssh `shell-bootstrap`: fetch `peer`'s ssh host keys over the
/// daemon's EXISTING link instead of a fresh cold establish, the
/// big win for `tunlion ssh` (pty already rode the warm link; the bootstrap was
/// the last cold-establish left). Sends `shell-bootstrap` and STASHES the reply
/// socket; the ack/deny handler completes it. A miss falls the client back to the
/// cold `shell_bootstrap`.
pub async fn handle_warm_bootstrap(
    conn: &Conn,
    pending: &mut PendingBootstraps,
    req: control::Req,
) {
    let (peer, ssh_port, account) = match &req.kind {
        control::ReqKind::Bootstrap { peer, ssh_port, account, .. } => (peer.clone(), *ssh_port, account.clone()),
        _ => return,
    };
    let Some((pid, t)) = warm_link_for(conn, &peer) else {
        log_warm_miss(conn, &peer);
        crate::conn::hold_or_answer_miss(conn, req, "warm-bootstrap", "no warm link to that peer").await;
        return;
    };
    let mut frame = json!({ "type": "shell-bootstrap", "v": 1, "ssh_port": ssh_port });
    if let Some(account) = account {
        frame["as"] = json!(account);
    }
    if t.send_control(&frame)
    .await
    .is_err()
    {
        req.reject_miss("warm link send failed").await;
        return;
    }
    let deadline = filament_transport::clock::Instant::now() + Duration::from_secs(12);
    pending.entry(pid).or_default().push((req.sock, deadline));
}

/// Complete every stashed `Bootstrap` waiter for `pid` with `reply`. Called from
/// the `shell-bootstrap-ack`/`-deny` arms; a no-op if none are pending (e.g. the
/// peer re-acked, or the waiter was already reaped).
pub async fn complete_warm_bootstrap(pending: &mut PendingBootstraps, pid: &str, reply: &Value) {
    if let Some(waiters) = pending.remove(pid) {
        for (mut sock, _) in waiters {
            control::send_reply(&mut sock, reply).await;
        }
    }
}

/// The words a bootstrap waiter gets when its link never carried the peer's
/// answer within the deadline.
pub const BOOTSTRAP_LINK_SILENT: &str = "warm link unresponsive: the device did not answer the ssh bootstrap; establishing fresh";

/// Answer expired bootstrap waiters (the peer never answered over the link):
/// each gets the typed miss ([`control::miss_reply`]), so the client falls
/// back to the cold path, and the silent link is dropped (`Ev::DropLink`,
/// as a zombie warm open is), so the loop re-forms a healthy one. A bare
/// close was read by the client as an unreadable answer, never a miss.
pub fn reap_warm_bootstraps(pending: &mut PendingBootstraps, tx: &tokio::sync::mpsc::UnboundedSender<net::Ev>) {
    if pending.is_empty() {
        return;
    }
    let now = filament_transport::clock::Instant::now();
    let mut expired = Vec::new();
    for (pid, waiters) in pending.iter_mut() {
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(waiters).into_iter().partition(|(_, deadline)| *deadline <= now);
        *waiters = kept;
        if !gone.is_empty() {
            let _ = tx.send(net::Ev::DropLink(pid.clone()));
            expired.extend(gone.into_iter().map(|(sock, _)| sock));
        }
    }
    pending.retain(|_, waiters| !waiters.is_empty());
    if !expired.is_empty() {
        // Off the loop: a slow client socket never holds it.
        tokio::spawn(async move {
            let reply = control::miss_reply(BOOTSTRAP_LINK_SILENT);
            for mut sock in expired {
                control::send_reply(&mut sock, &reply).await;
            }
        });
    }
}

/// Warm PTY session -> (link pid, stream sid), so a later `pty-resize` can find
/// the stream. Shared by the daemon handlers.
pub type WarmPtys = std::sync::Arc<std::sync::Mutex<HashMap<String, (String, u32)>>>;

/// The scoped reason a finished warm PTY bridge last saw, keyed by session.
/// The bridge consumes the peer's `l2-close{err}` after the socket ends and
/// parks it here; the one-shot client asks once so it can exit nonzero with
/// the reason instead of rendering a clean EOF. Bounded: a new bridge for the
/// same session overwrites it, and the query removes it.
static WARM_PTY_END_REASONS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, crate::refusal::Refused>>,
> = std::sync::OnceLock::new();

pub fn record_warm_pty_end(session: &str, reason: crate::refusal::Refused) {
    let reasons = WARM_PTY_END_REASONS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    reasons
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .insert(session.to_string(), reason);
}

/// The value parked for a bridge whose stream the PEER closed cleanly while
/// the link was still alive: the shell exited. Empty, so it can never collide
/// with a real reason (every scoped close carries text).
pub const WARM_PTY_EXITED: &str = "";

/// Record that the warm bridge for `session` ended because the shell exited,
/// unless a scoped reason is already parked (a revoke must stay a revoke).
///
/// Only a stream that closed while the link was alive counts, the same test
/// the cold initiator applies (`dropped = !transport.is_alive()`). A link that
/// died closes every stream through `shutdown_all` after it is marked dead, so
/// a drop is never recorded here and the client still reattaches. The client
/// reads a missing marker as a drop, which is the safe side: the worst case is
/// one resume-only attach that finds no session.
pub fn record_warm_pty_exit(session: &str) {
    let reasons = WARM_PTY_END_REASONS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    reasons
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .entry(session.to_string())
        .or_insert_with(|| crate::refusal::Refused::plain(WARM_PTY_EXITED));
}

/// Whether a finished warm bridge counts as a clean shell exit. Pure, so both
/// directions are pinned by tests: a live link with no scoped reason is an
/// exit; anything else (dead link, unknown) is a drop the client resumes.
pub fn warm_pty_ended_by_exit(reason_recorded: bool, link_alive: bool) -> bool {
    !reason_recorded && link_alive
}

/// Warm PTY bridges that have not yet recorded how they ended, by session.
/// The client learns its stream ended (EOF) from the bridge's writer, BEFORE
/// the bridge records the peer's reason: a one-shot that asked in that gap
/// read "nothing recorded" as a clean exit, exit 0 for a session lockdown or
/// a revoke had cut (the 20 ms watcher only narrowed the gap).
static WARM_PTY_BRIDGES: std::sync::OnceLock<
    std::sync::Mutex<HashMap<String, tokio::sync::watch::Receiver<bool>>>,
> = std::sync::OnceLock::new();

fn warm_pty_bridges() -> std::sync::MutexGuard<'static, HashMap<String, tokio::sync::watch::Receiver<bool>>> {
    WARM_PTY_BRIDGES
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

/// A bridge for `session` starts: until it ends, its end is unsettled.
pub fn begin_warm_pty_bridge(session: &str) -> tokio::sync::watch::Sender<bool> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    warm_pty_bridges().insert(session.to_string(), rx);
    tx
}

/// The bridge recorded its end: answer every question waiting on it, and
/// drop the slot unless a newer bridge for the session owns it.
pub fn end_warm_pty_bridge(session: &str, bridge: tokio::sync::watch::Sender<bool>) {
    let _ = bridge.send(true);
    let mut m = warm_pty_bridges();
    if m.get(session).is_some_and(|rx| rx.same_channel(&bridge.subscribe())) {
        m.remove(session);
    }
}

/// How `session` ended, once its bridge has recorded it. A bridge whose task
/// ended without saying (its sender dropped) settles too: nothing is waited
/// on forever.
pub async fn settled_warm_pty_end(session: &str) -> Option<crate::refusal::Refused> {
    let pending = warm_pty_bridges().get(session).cloned();
    if let Some(mut rx) = pending {
        let _ = rx.wait_for(|done| *done).await;
    }
    take_warm_pty_end(session)
}

pub fn take_warm_pty_end(session: &str) -> Option<crate::refusal::Refused> {
    let reasons = WARM_PTY_END_REASONS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    reasons
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(session)
}

/// Dispatch one warm-reuse control request to the right handler.
pub async fn handle_warm_req(
    conn: &Conn,
    l2_muxes: &mut crate::l2::MuxMap,
    warm_ptys: &WarmPtys,
    tx: &tokio::sync::mpsc::UnboundedSender<filament_transport::net::Ev>,
    req: control::Req,
) {
    match &req.kind {
        control::ReqKind::Open { .. } => handle_warm_open(conn, l2_muxes, tx, req).await,
        // Dial is handled inline in the daemon loop (it needs the L3 manager);
        // answer defensively if it ever reaches here.
        control::ReqKind::Dial { .. } => req.reject("dial not handled here").await,
        control::ReqKind::Pty { .. } => handle_warm_pty(conn, l2_muxes, warm_ptys, tx, req).await,
        control::ReqKind::Stream { .. } => handle_warm_stream(conn, l2_muxes, tx, req).await,
        control::ReqKind::Resize { .. } => handle_warm_resize(l2_muxes, warm_ptys, req).await,
        control::ReqKind::WarmPtyReason { .. } => handle_warm_pty_reason(req).await,
        control::ReqKind::Exec { .. } => {
            crate::l2::warm_exec::handle_warm_exec(conn, l2_muxes, tx, req).await
        }
        control::ReqKind::SendLink { .. } => {
            crate::l2::warm_send::handle_warm_send(conn, req).await
        }
        control::ReqKind::Ping { .. } => handle_warm_ping(conn, req).await,
        control::ReqKind::RemoteLockdown { .. } => handle_remote_lockdown(conn, req).await,
        // Bootstrap is dispatched before this (it defers its reply), so it never
        // reaches here; reject defensively so a future caller falls back to cold.
        control::ReqKind::Bootstrap { .. } => req.reject("bootstrap not handled here").await,
        // Reconfigure is handled inline in the daemon loop (it mutates loop state),
        // so it never reaches this dispatcher; answer defensively if it ever does.
        control::ReqKind::Reconfigure { .. } => {
            req.reply(&json!({ "ok": true, "live": false })).await
        }
        // ReqKind::Arm is gone: the mint writes armed.json directly (no IPC),
        // and the per-tick arm-gate reads it. See cli/src/armed.rs.
        // ReloadExpose is likewise handled inline in the daemon loop (it owns the
        // Exposer); answer defensively if it ever reaches here.
        control::ReqKind::ReloadExpose => {
            req.reply(&json!({ "ok": true, "live": false, "count": 0 }))
                .await
        }
        // L3State is handled inline in the daemon loop (it owns the endpoint);
        // never claim `ready` from here.
        control::ReqKind::L3State => {
            req.reply(&json!({
                "ok": true,
                "l3": {"state": "down", "mode": "none", "reason": "L3 state is served by the daemon loop"}
            }))
            .await
        }
        // Reload is handled inline in the daemon loop (it self-SIGTERMs); answer
        // defensively if it ever reaches here.
        control::ReqKind::Reload => req.reply(&json!({ "ok": true, "reloading": false })).await,
        // Wake is handled inline in the daemon loop (its whole purpose is to make
        // the loop iterate); answer defensively if it ever reaches here.
        control::ReqKind::Wake => req.reply(&json!({ "ok": true })).await,
        // RevocationSync is handled inline in the daemon loop (it owns the
        // device list and the links it must close). Never confirm it from here:
        // `ok:false` makes the caller say the revocation is not yet confirmed.
        control::ReqKind::RevocationSync => req.reply(&json!({ "ok": false })).await,
        control::ReqKind::AccessSync => req.reply(&json!({ "ok": false })).await,
        // Mount/Unmount/ListMounts/MountHealth are handled inline in the daemon
        // loop (they need access to DaemonMounts); answer defensively if reached.
        control::ReqKind::Mount { .. } => req.reject("mount not handled here").await,
        control::ReqKind::Unmount { .. } => req.reject("unmount not handled here").await,
        control::ReqKind::ListMounts => req.reject("list-mounts not handled here").await,
        control::ReqKind::MountHealth { .. } => req.reject("mount-health not handled here").await,
        control::ReqKind::CapStatus => req.reject("cap-status not handled here").await,
        control::ReqKind::ListWarm => req.reject("list-warm not handled here").await,
        control::ReqKind::FleetRendezvous { .. } => {
            req.reject("fleet-rendezvous not handled here").await
        }
        control::ReqKind::ListPending => req.reject("list-pending not handled here").await,
        control::ReqKind::ApproveRequest { .. } => {
            req.reject("approve-request not handled here").await
        }
        control::ReqKind::DenyRequest { .. } => req.reject("deny-request not handled here").await,
        control::ReqKind::Depart => req.reply(&json!({ "ok": false, "told": 0 })).await,
    }
}

/// DEBUG: every link that names `peer`, and which one the warm path chose, so
/// a slow warm open on a peer with more than one link is diagnosable.
fn log_warm_pick(conn: &Conn, peer: &str, chosen: &str) {
    for (p, l) in conn.links.iter() {
        if !l
            .verified_name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(peer))
        {
            continue;
        }
        conn.log.debug(&format!(
            "warm-pick '{peer}': pid={p} chosen={} direct={} verdict={:?} deferred_left={}",
            p == chosen,
            l.direct,
            conn.link_liveness(p),
            conn.is_deferred_left(p),
        ));
    }
}

/// Warm-reuse: open a raw L2 stream to `peer:rport` over its existing link and
/// bridge it to the client's unix socket (nc/ssh/forward fast path).
pub async fn handle_warm_open(
    conn: &Conn,
    l2_muxes: &mut crate::l2::MuxMap,
    tx: &tokio::sync::mpsc::UnboundedSender<filament_transport::net::Ev>,
    req: control::Req,
) {
    let control::ReqKind::Open { peer, rport, .. } = &req.kind else {
        return;
    };
    let (peer, rport) = (peer.clone(), *rport);
    let Some((pid, t)) = warm_link_for(conn, &peer) else {
        log_warm_miss(conn, &peer);
        crate::conn::hold_or_answer_miss(conn, req, "warm-open", "no warm link to that peer").await;
        return;
    };
    log_warm_pick(conn, &peer, &pid);
    conn.log.say(&format!(
        "warm-open: '{peer}' port {rport} placed on {}",
        conn.links.get(&pid).map_or_else(|| format!("pid={pid}"), |l| conn.link_facts(&pid, l))
    ));
    // Reuse the SAME per-peer mux the event loop routes inbound L2 frames to.
    let mux = crate::l2::mux_for_link(l2_muxes, &pid, &t, conn.host.clone(), &conn.log).await;
    let tx = tx.clone();
    let log = conn.log.clone();
    // SELF-HEALING warm-reuse: VERIFY the held link still delivers BEFORE committing
    // the client. Open the stream and wait for the first inbound frame (sshd's
    // banner - the byte we needed anyway, so a healthy link pays ~1 RTT and nothing
    // extra), then accept. A zombie link (alive at the QUIC layer but black-holing
    // new streams - the studio hang) yields nothing within the window, so we DROP it
    // (the loop re-forms a healthy one, keeping warm-reuse fast) and REJECT, which
    // makes the client's `try_open` return None and fall straight through to a fresh
    // establish. Verifying before accepting is what makes the fallback INSTANT: an
    // accepted-then-dead connection would instead stall the client until ITS own
    // timeout (the 25s ssh ConnectTimeout we measured). Spawned so the verify wait
    // never blocks the event loop (F8).
    tokio::spawn(async move {
        let verdict =
            crate::l2::open_stream_verified_reason(&mux, rport, crate::l2::warm_verify_window())
                .await;
        if !warm_open_keeps_link(&verdict) {
            let _ = tx.send(filament_transport::net::Ev::DropLink(pid.clone()));
        }
        match verdict {
            crate::l2::WarmOpen::Opened(sid, first, rx) => {
                let sock = req.accept().await;
                crate::l2::serve_verified_stream(mux, sid, sock, first, rx).await;
            }
            // The peer ANSWERED: the link is healthy, keep it, and relay the
            // reason so the client can show it (it used to be read as a zombie).
            crate::l2::WarmOpen::Refused(reason) => {
                log.debug(&format!(
                    "tunlion: warm open to '{peer}':{rport} refused by the peer ({reason})"
                ));
                req.reject_refused(&reason).await;
            }
            // This end refused its own fresh sid. Nothing was sent and the
            // link says nothing about its health (it may carry live shells),
            // so keep it; the client falls back to a fresh path.
            crate::l2::WarmOpen::Unavailable(why) => {
                log.debug(&format!(
                    "tunlion: warm open to '{peer}':{rport} not possible on this link ({why}); keeping the link"
                ));
                req.reject_miss(&format!("no warm path: {why}")).await;
            }
            crate::l2::WarmOpen::Dead(e) => {
                log.debug(&format!(
                    "tunlion: warm link to '{peer}' is a zombie ({e}); dropping + establishing fresh"
                ));
                req.reject_miss("warm link unresponsive; establishing fresh")
                    .await;
            }
        }
    });
}

/// A stream to `peer` over its held link, for every verb that reaches a member
/// (see [`control::ReqKind::Stream`]). The daemon opens and waits; the client
/// only ever sees the answer, then the bytes.
pub async fn handle_warm_stream(
    conn: &Conn,
    l2_muxes: &mut crate::l2::MuxMap,
    tx: &tokio::sync::mpsc::UnboundedSender<filament_transport::net::Ev>,
    req: control::Req,
) {
    let control::ReqKind::Stream { peer, open, .. } = &req.kind else {
        return;
    };
    let (peer, open) = (peer.clone(), open.clone());
    let Some((pid, t)) = warm_link_for(conn, &peer) else {
        log_warm_miss(conn, &peer);
        crate::conn::hold_or_answer_miss(conn, req, "warm-stream", "no warm link to that peer").await;
        return;
    };
    log_warm_pick(conn, &peer, &pid);
    let mux = crate::l2::mux_for_link(l2_muxes, &pid, &t, conn.host.clone(), &conn.log).await;
    let tx = tx.clone();
    let log = conn.log.clone();
    tokio::spawn(async move {
        match crate::l2::open_member_stream(&mux, open, Duration::from_secs(15)).await {
            crate::l2::MemberOpen::Opened(sid, rx, ack) => {
                let mut sock = req.accept_with(&json!({ "ack": ack })).await;
                // One line back: a frame to send now the ack is in, or `{}`.
                let follow = read_one_line(&mut sock).await;
                if let Some(frame) = follow.as_ref().and_then(|v| v.get("control")).filter(|c| c.is_object()) {
                    let mut frame = frame.clone();
                    frame["sid"] = json!(sid);
                    let _ = mux.transport().send_control(&frame).await;
                }
                crate::l2::mux::serve_stream(mux, sid, sock, rx, true, None, None, None).await;
            }
            crate::l2::MemberOpen::Refused(reason) => {
                log.debug(&format!("tunlion: stream to '{peer}' refused by the peer ({reason})"));
                req.reject_refused(&reason).await;
            }
            crate::l2::MemberOpen::Unavailable(why) => {
                req.reject_miss(&format!("no warm path: {why}")).await;
            }
            crate::l2::MemberOpen::Dead(e) => {
                log.debug(&format!("tunlion: warm link to '{peer}' did not deliver ({e}); dropping it"));
                let _ = tx.send(filament_transport::net::Ev::DropLink(pid.clone()));
                req.reject_miss("warm link unresponsive").await;
            }
        }
    });
}

/// One JSON line off a client socket, read a byte at a time so the stream bytes
/// that follow are never consumed. None when the client closed, sent no JSON
/// object, or ran past a small bound.
async fn read_one_line(sock: &mut control::ControlStream) -> Option<Value> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        if sock.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > 4096 {
            return None;
        }
    }
    serde_json::from_slice::<Value>(&buf).ok().filter(|v| v.is_object())
}

/// Does the daemon keep the warm link after this open verdict? Only a link
/// that failed to deliver (`Dead`) is dropped. A refusal is the peer
/// answering, and `Unavailable` is this end's own sid bookkeeping: neither
/// says anything against a link that may carry live shells.
pub(crate) fn warm_open_keeps_link(v: &crate::l2::WarmOpen) -> bool {
    !matches!(v, crate::l2::WarmOpen::Dead(_))
}

/// [`warm_open_keeps_link`] for the warm PTY open.
pub(crate) fn warm_pty_keeps_link(v: &crate::l2::WarmPtyVerdict) -> bool {
    !matches!(v, crate::l2::WarmPtyVerdict::LinkDead)
}

/// Warm-reuse: open a PTY on `peer` over its existing link and bridge it to the
/// client's stdio socket (the `tunlion shell` fast path). Records the session->sid
/// so a later `pty-resize` can find it; the entry is dropped when the bridge ends.
pub async fn handle_warm_pty(
    conn: &Conn,
    l2_muxes: &mut crate::l2::MuxMap,
    warm_ptys: &WarmPtys,
    tx: &tokio::sync::mpsc::UnboundedSender<filament_transport::net::Ev>,
    req: control::Req,
) {
    let control::ReqKind::Pty {
        peer,
        session,
        cols,
        rows,
        term,
        cmd,
        ask,
        keep,
        account,
        resume_from,
        hold_until,
    } = req.kind.clone()
    else {
        return;
    };
    let Some((pid, t)) = warm_link_for(conn, &peer) else {
        log_warm_miss(conn, &peer);
        // A replacement link for the peer is still connecting (its key, caps
        // or heartbeat still landing): hold the shell open until it is Up or
        // the hold runs out, the same decision as a warm exec. Nothing was
        // sent to the peer yet, so holding is safe.
        crate::conn::hold_or_answer_miss(conn, req, "warm-pty", "no warm link to that peer").await;
        return;
    };
    let mux = crate::l2::mux_for_link(l2_muxes, &pid, &t, conn.host.clone(), &conn.log).await;
    let warm_ptys = warm_ptys.clone();
    let tx = tx.clone();
    let log = conn.log.clone();
    let verify = crate::l2::warm_verify_window();
    let rehold = conn.rehold_handle();
    // SELF-HEALING warm pty, same shape as handle_warm_open: VERIFY the held link
    // delivers (the acceptor's pty-open-ack, or output if it comes first)
    // BEFORE recording the session and accepting the terminal. On a zombie
    // link we DROP it and REJECT, so the client falls straight through to a cold
    // pty rather than getting a dead terminal. Spawned so the verify wait never
    // blocks the event loop (F8).
    tokio::spawn(async move {
        let verdict =
            crate::l2::open_pty_stream_verified(&mux, &session, cols, rows, &term, &cmd, ask, account.as_deref(), resume_from, verify)
                .await;
        if !warm_pty_keeps_link(&verdict) {
            let _ = tx.send(filament_transport::net::Ev::DropLink(pid.clone()));
        }
        match verdict {
            crate::l2::WarmPtyVerdict::Opened(sid, first, rx_pipe) => {
                // A new bridge owns this session's reason slot: never let a
                // previous run's scoped close answer a later clean exit.
                let _ = take_warm_pty_end(&session);
                // Until this bridge has recorded how it ended, a question
                // about this session waits for that answer (see
                // `settled_warm_pty_end`).
                let bridge = begin_warm_pty_bridge(&session);
                if let Ok(mut m) = warm_ptys.lock() {
                    m.insert(session.clone(), (pid, sid));
                }
                // Record the reason the moment the mux receives it. Waiting
                // until `serve_verified_stream` returns includes its trailing
                // close send, which can stall on a dying link while the client
                // has already stopped polling.
                let watch_mux = mux.clone();
                let watch_session = session.clone();
                let watcher = tokio::spawn(async move {
                    loop {
                        if let Some(reason) = watch_mux.take_close_err(sid).await {
                            record_warm_pty_end(&watch_session, reason);
                            break;
                        }
                        if !carries(&watch_mux.transport()) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                });
                let sock = req.accept().await;
                // #927: a second handle on the client's socket, only to ask
                // whether the client hung up (see `peer_hung_up`).
                let probe = sock.hangup_probe();
                // Keep a handle so the peer's scoped close reason can be read
                // after the bridge ends. The bridge records it in the mux but
                // never consumed it on this path, which made a one-shot PTY
                // report a clean EOF (rc 0) for an access-revoked session.
                let ended = mux.clone();
                let serve = crate::l2::serve_verified_stream_until_close(mux, sid, sock, first, rx_pipe);
                tokio::pin!(serve);
                // The client process went away (its terminal closed: SIGHUP,
                // SIGTERM, SIGKILL) while the link lives. That is a hangup, not
                // a drop: nobody can reattach (the session id lived only in that
                // process), so the remote shell is ended with the same
                // `pty-close` the browser's close button sends. Before this an
                // idle shell gave the bridge nothing to fail on, so the stream
                // and the shell leaked on both ends until the peer refused new
                // shells with "too many streams" (#927).
                //
                // A NAMED session (`keep`) is meant to be picked up by a later
                // run, so its client going away DETACHES it instead: the
                // bridge releases the stream and its `l2-close` makes the
                // acceptor detach, which the idle and per-peer bounds cover.
                let mut hung_up = false;
                let end = tokio::select! {
                    biased;
                    end = &mut serve => end,
                    _ = client_hung_up(probe.as_ref()) => {
                        // Only while the stream is still ours: a stream the
                        // peer already closed is a shell that exited, whose
                        // client is simply leaving after reading the EOF.
                        if ended.has_stream(sid).await {
                            hung_up = true;
                            if keep {
                                ended.drop_stream(sid).await;
                            } else {
                                send_pty_hangup(&ended, &session, &log, &peer).await;
                            }
                        }
                        // The acceptor answers by closing the stream, which
                        // ends the bridge. Bounded: if it never does, release
                        // our half, which closes it toward the peer too.
                        match tokio::time::timeout(WARM_HANGUP_CONFIRM, &mut serve).await {
                            Ok(end) => end,
                            Err(_) => {
                                ended.drop_stream(sid).await;
                                tokio::time::timeout(WARM_HANGUP_CONFIRM, &mut serve)
                                    .await
                                    .unwrap_or(crate::l2::mux::StreamEnd {
                                        close: Some(json!({ "type": "l2-close", "sid": sid })),
                                        ended_here: true,
                                    })
                            }
                        }
                    }
                };
                // A client that died while its shell was WRITING: the bridge
                // failed on the dead socket before the poll looked. Same
                // hangup, and it must reach the peer BEFORE our `l2-close`,
                // which on its own only detaches the session.
                if !hung_up
                    && end.ended_here
                    && writable(&ended.transport())
                    && probe.as_ref().is_some_and(|p| p.peer_hung_up())
                {
                    hung_up = true;
                    if !keep {
                        send_pty_hangup(&ended, &session, &log, &peer).await;
                    }
                }
                watcher.abort();
                let reason = ended.take_close_err(sid).await;
                let recorded = reason.is_some();
                // A hung-up client will never ask how its session ended; parking
                // an answer for it would only grow the map.
                if let Some(reason) = reason.filter(|_| !hung_up) {
                    record_warm_pty_end(&session, reason);
                }
                if !hung_up && warm_pty_ended_by_exit(recorded, writable(&ended.transport())) {
                    record_warm_pty_exit(&session);
                }
                // The end is recorded: a client that saw its EOF and asked how
                // the session ended gets this answer now, never the empty one
                // it got when it asked before the bridge recorded. Our own
                // l2-close goes after, since it can stall on a dying link.
                end_warm_pty_bridge(&session, bridge);
                if let Some(close) = &end.close {
                    let _ = ended.transport().send_control(close).await;
                }
                // Bridge ended (shell exit / client gone / link drop): drop our
                // entry, but only if it is still ours (a reconnect may have
                // replaced it).
                if let Ok(mut m) = warm_ptys.lock() {
                    if m.get(&session).map(|(_, s)| *s == sid).unwrap_or(false) {
                        m.remove(&session);
                    }
                }
            }
            crate::l2::WarmPtyVerdict::Refused(reason) => {
                log.debug(&format!(
                    "tunlion: warm pty to '{peer}' refused by the peer ({reason})"
                ));
                req.reject_refused(&reason).await;
            }
            crate::l2::WarmPtyVerdict::Unavailable(why) => {
                log.debug(&format!(
                    "tunlion: warm pty to '{peer}' not possible on this link ({why}); keeping the link"
                ));
                req.reject_miss(&format!("no warm path: {why}")).await;
            }
            crate::l2::WarmPtyVerdict::LinkDead => {
                // The link died under the open (or never answered). A
                // replacement may be connecting: put the request back in the
                // held queue instead of bouncing the client to a cold path
                // that a member cannot take. It is served on the replacement's
                // up event or rejected when the hold runs out.
                let now = filament_transport::clock::Instant::now();
                let held_out = hold_until.is_some_and(|u| now >= u);
                if !held_out {
                    log.debug(&format!(
                        "tunlion: warm pty link to '{peer}' died; holding for its replacement"
                    ));
                    rehold(req);
                    let _ = tx.send(filament_transport::net::Ev::BuildWake);
                } else {
                    log.debug(&format!(
                        "tunlion: warm pty link to '{peer}' died; hold ran out, establishing fresh"
                    ));
                    req.reject_miss("warm link unresponsive; establishing fresh")
                        .await;
                }
            }
            crate::l2::WarmPtyVerdict::Silent => {
                // Clean end, no output: accept and drop at once so the
                // client reads EOF as exit 0 (the cold path's Exited).
                // Nothing is recorded (no live session exists to reattach).
                log.debug(&format!(
                    "tunlion: warm pty to '{peer}' exited cleanly with no output"
                ));
                let _sock = req.accept().await;
            }
        }
    });
}

/// How long the warm bridge waits for the acceptor to close a hung-up client's
/// stream before releasing its own half.
const WARM_HANGUP_CONFIRM: Duration = Duration::from_secs(3);

/// How often the warm bridge asks whether its client hung up. A hangup is
/// noticed within this, so a closed terminal ends its remote shell promptly.
const WARM_HANGUP_POLL: Duration = Duration::from_millis(500);

/// Resolves once the warm bridge's client hung up; never without a probe.
async fn client_hung_up(probe: Option<&tunlion_client::HangupProbe>) {
    let Some(probe) = probe else {
        return std::future::pending().await;
    };
    let mut tick = tokio::time::interval(WARM_HANGUP_POLL);
    loop {
        tick.tick().await;
        if probe.peer_hung_up() {
            return;
        }
    }
}

/// End a hung-up warm client's remote session: `pty-close` by its client id,
/// which the acceptor resolves only within this link's own PTY bindings.
async fn send_pty_hangup(mux: &crate::l2::Mux, session: &str, log: &std::sync::Arc<dyn crate::host::LogSink>, peer: &str) {
    log.debug(&format!(
        "tunlion: warm pty client for '{peer}' hung up; ending the remote session"
    ));
    let _ = mux
        .transport()
        .send_control(&json!({ "type": "pty-close", "session": session }))
        .await;
}

/// Warm-reuse: relay a window-size change to an already-open warm PTY (by session).
pub async fn handle_warm_resize(
    l2_muxes: &crate::l2::MuxMap,
    warm_ptys: &WarmPtys,
    req: control::Req,
) {
    let control::ReqKind::Resize {
        session,
        cols,
        rows,
    } = &req.kind
    else {
        return;
    };
    let (cols, rows) = (*cols, *rows);
    let target = warm_ptys.lock().ok().and_then(|m| m.get(session).cloned());
    if let Some((pid, sid)) = target {
        if let Some(mux) = l2_muxes.get(&pid) {
            let _ = mux
                .transport()
                .send_control(
                    &json!({ "type": "pty-resize", "sid": sid, "cols": cols, "rows": rows }),
                )
                .await;
        }
    }
    req.accept().await; // close the client's short connection cleanly
}

/// Answer the scoped end reason a finished warm PTY bridge recorded, if any.
/// Consuming the entry keeps the map bounded; a clean end answers `ok` alone.
/// Warm reuse and its `control::Req` are unix-only, so this handler must be
/// too: the non-unix `Req` has no `kind` field.
pub async fn handle_warm_pty_reason(req: control::Req) {
    let control::ReqKind::WarmPtyReason { session } = &req.kind else {
        return;
    };
    let session = session.clone();
    // Answered off the event loop: the answer may wait for the bridge to
    // record its end, and the bridge needs the loop to get there.
    tokio::spawn(async move {
        match settled_warm_pty_end(&session).await {
            Some(reason) if reason.reason == WARM_PTY_EXITED => {
                req.reply(&json!({ "ok": true, "exited": true })).await
            }
            Some(reason) => {
                let mut reply = json!({ "ok": true, "reason": reason.reason });
                reason.annotate(&mut reply);
                req.reply(&reply).await
            }
            None => req.reply(&json!({ "ok": true })).await,
        }
    });
}

#[cfg(test)]
mod warm_pty_end_tests {
    use super::*;

    /// The 1-in-6 lockdown false success: the one-shot client saw its EOF
    /// and asked how the session ended before the bridge recorded the
    /// peer's reason, read "nothing" as a clean exit and exited 0. A
    /// question asked in that gap now waits for the bridge's record.
    #[tokio::test]
    async fn a_question_asked_before_the_bridge_recorded_gets_the_reason() {
        let session = "f1b-gap";
        let bridge = begin_warm_pty_bridge(session);
        let asked = tokio::spawn(async move { settled_warm_pty_end(session).await });
        // The client asked first; the bridge records after.
        tokio::task::yield_now().await;
        assert!(!asked.is_finished(), "answered before the bridge recorded anything");
        record_warm_pty_end(session, crate::refusal::Refused::plain("lockdown is on"));
        end_warm_pty_bridge(session, bridge);
        let got = asked.await.expect("the question ends");
        assert_eq!(got.map(|r| r.reason).as_deref(), Some("lockdown is on"));
        // Settled: a later question waits on nothing.
        assert!(settled_warm_pty_end(session).await.is_none());
    }

    /// A bridge whose task is gone without recording settles the question.
    #[tokio::test]
    async fn a_bridge_that_vanished_does_not_hold_the_question() {
        let session = "f1b-vanished";
        drop(begin_warm_pty_bridge(session));
        assert!(settled_warm_pty_end(session).await.is_none());
    }
}

#[cfg(test)]
mod lockdown_key_tests {
    use super::lockdown_requester_key;
    use crate::host::NoHost;
    use crate::shell_gate::link_fixture::link;
    use filament_cap::capability::BindingStrength;
    use std::sync::Arc;

    #[test]
    fn an_unproven_link_gets_no_lockdown_challenge_keyed_to_it() {
        let mut l = link(Arc::new(NoHost), Some([7; 32]), None);
        assert_eq!(lockdown_requester_key(Some(&l)), Some([7; 32]), "proved: its key");
        for b in [BindingStrength::Inferred, BindingStrength::None] {
            l.identity_binding = b;
            assert_eq!(lockdown_requester_key(Some(&l)), None, "{b:?} names no key");
        }
        assert_eq!(lockdown_requester_key(None), None);
    }
}

#[cfg(test)]
mod route_label_tests {
    use super::route_label;

    /// #944: a WebRTC link whose selected pair is direct is not "relay".
    #[test]
    fn a_webrtc_link_is_named_by_its_selected_pair() {
        assert_eq!(route_label(false, "direct-quic", None, Some("direct over eth0".into())), "direct over eth0");
        assert_eq!(route_label(false, "direct-quic", None, Some("relay".into())), "relay");
        // Unreadable pair: not known, so not claimed either way.
        assert_eq!(route_label(false, "direct-quic", None, None), "unknown");
        // A direct QUIC link keeps its own label; no ICE pair is consulted.
        assert_eq!(route_label(true, "direct-quic", None, Some("relay".into())), "direct-quic");
        assert_eq!(route_label(true, "lan", None, None), "lan");
        // The LAN transport at a local-network address is the local network;
        // at a public address it crossed the internet, and is direct.
        let at = |a: &str| Some(a.parse::<std::net::SocketAddr>().unwrap());
        for local in ["192.168.1.20:47821", "10.0.0.5:47821", "[fe80::1]:47821", "[fd00::2]:47821", "100.101.102.103:47821"] {
            assert_eq!(route_label(true, "lan", at(local), None), "lan", "{local}");
        }
        for public in ["102.89.84.102:41851", "[2a01:4f8::1]:47821"] {
            let label = route_label(true, "lan", at(public), None);
            assert_eq!(label, "direct-quic", "{public}");
            assert_eq!(crate::route_kind::RouteKind::parse(&label), Some(crate::route_kind::RouteKind::Direct));
            assert_eq!(crate::route_kind::RouteKind::reach_words(&label), "direct");
        }
    }
}

#[cfg(test)]
mod liveness_tests {
    use super::*;

    /// A stream the peer closed on a live link is the shell exiting; a stream
    /// closed because the link died is a drop, and so is anything carrying a
    /// scoped reason. Recording a drop as an exit would end a session the
    /// user expects to resume, so the dead-link direction is pinned too.
    #[test]
    fn only_a_live_link_with_no_reason_is_an_exit() {
        assert!(warm_pty_ended_by_exit(false, true));
        assert!(!warm_pty_ended_by_exit(false, false), "a dead link is a drop");
        assert!(!warm_pty_ended_by_exit(true, true), "a scoped close is not an exit");
        assert!(!warm_pty_ended_by_exit(true, false));
    }

    #[test]
    fn exit_marker_never_overwrites_a_scoped_reason() {
        record_warm_pty_end("s-revoked", crate::refusal::Refused::plain("revoked"));
        record_warm_pty_exit("s-revoked");
        assert_eq!(take_warm_pty_end("s-revoked").map(|r| r.reason).as_deref(), Some("revoked"));

        record_warm_pty_exit("s-exited");
        assert_eq!(take_warm_pty_end("s-exited").map(|r| r.reason).as_deref(), Some(WARM_PTY_EXITED));
        assert_eq!(take_warm_pty_end("s-exited"), None, "the query consumes it");
    }
}

/// The refused links `status` shows: every recorded refusal still current
/// against the proven links held now ([`crate::conn::refusal_is_current`]),
/// sorted by name. Pure.
pub fn refused_json(
    refused: &crate::sim_rt::SimHashMap<String, crate::conn::HeldRefusal>,
    linked: &[crate::conn::ProvenPeer],
) -> Value {
    let mut out: Vec<(&String, &crate::conn::HeldRefusal)> =
        refused.iter().filter(|(name, h)| crate::conn::refusal_is_current(name, h, linked)).collect();
    out.sort_by(|a, b| a.0.cmp(b.0));
    Value::Array(
        out.into_iter()
            .map(|(name, h)| {
                let mut v = json!({ "name": name, "reason": h.why, "at": h.at });
                if let Some(code) = h.code {
                    v["code"] = json!(code.as_wire());
                }
                if let Some(key) = &h.key {
                    v["key"] = json!(key);
                }
                // Who the refusal is held as from: a proved key, the record
                // this end dialed, or only a name claimed on the fleet channel.
                v["by"] = json!(if h.dialed {
                    "dialed"
                } else if h.key.is_some() {
                    "proved"
                } else if h.claimed.is_some() {
                    "claimed"
                } else {
                    "unknown"
                });
                if let Some(claimed) = &h.claimed {
                    v["claimed"] = json!(claimed);
                }
                if let Some(rule) = &h.rule {
                    v["rule"] = json!(rule);
                }
                v
            })
            .collect(),
    )
}

#[cfg(test)]
mod refused_tests {
    use super::*;

    #[test]
    fn a_held_refusal_lists_the_rule_that_refused() {
        let mut refused = crate::sim_rt::SimHashMap::default();
        let held = crate::conn::HeldRefusal::on(None, None, "a never rule refuses this".into(), 3, Some(crate::refusal::Code::NotGranted))
            .by_rule(Some("r-0123abcd".into()));
        refused.insert("mac".to_string(), held);
        let v = refused_json(&refused, &[]);
        assert_eq!(v[0]["rule"], "r-0123abcd");
        let plain = crate::conn::HeldRefusal::on(None, None, "device revoked".into(), 4, None);
        refused.insert("mac".to_string(), plain);
        assert!(refused_json(&refused, &[])[0].get("rule").is_none(), "no rule named, none listed");
    }

    #[test]
    fn a_refused_peer_is_listed_with_its_reason_until_it_links_again() {
        let mut refused = crate::sim_rt::SimHashMap::default();
        let held = |why: &str, at, code, key: Option<&str>| crate::conn::HeldRefusal {
            key: key.map(str::to_string),
            ..crate::conn::HeldRefusal::on(None, None, why.to_string(), at, code)
        };
        let linked = |name: &str| [crate::conn::ProvenPeer { name: name.into(), key: None, install: None, generation: None }];
        refused.insert("old-laptop".to_string(), held("the other device did not run it", 7, None, None));
        refused.insert(
            "phone".to_string(),
            held("device revoked", 9, Some(crate::refusal::Code::CertRevoked), Some("ab12")),
        );
        let v = refused_json(&refused, &linked("laptop"));
        assert_eq!(
            v,
            json!([
                { "name": "old-laptop", "reason": "the other device did not run it", "at": 7, "by": "unknown" },
                { "name": "phone", "reason": "device revoked", "at": 9, "code": "cert-revoked", "key": "ab12", "by": "proved" },
            ])
        );
        let v = refused_json(&refused, &linked("phone"));
        assert_eq!(v.as_array().unwrap().len(), 1, "a peer linked again is no longer shown refused");
    }
}

#[cfg(test)]
mod listed_name_tests {
    use super::listed_link_name;

    /// A key-joined device's link proves no name; it is listed under the key
    /// name of the key it authenticated, never under its presence name.
    #[test]
    fn a_link_is_listed_by_its_proved_name_else_its_key_name() {
        let k = [0xcd; 32];
        assert_eq!(listed_link_name(Some("studio"), true, Some(&k)).as_deref(), Some("studio"));
        assert_eq!(listed_link_name(None, false, Some(&k)).as_deref(), Some("cdcdcdcdcdcdcdcdcdcd"));
        assert_eq!(listed_link_name(None, true, Some(&k)).as_deref(), Some("cdcdcdcdcdcdcdcdcdcd"));
        // A proved name with an authenticated key lists under it (below);
        // a name with neither pair trust nor an authenticated key, and a
        // link with no proof at all, are not listed.
        assert_eq!(listed_link_name(Some("studio"), false, None), None);
        assert_eq!(listed_link_name(None, false, None), None);
    }

    /// A fleet sibling holds no pair secret with this device, so its link is
    /// never `trusted`; its verified hello resolved the name from the
    /// proven certificate key, and it lists under that name. A link whose
    /// peer merely claims a fleet name proved nothing: no verified name
    /// and no authenticated key, so it is not listed under the claim.
    #[test]
    fn a_verified_fleet_sibling_lists_under_its_proved_name() {
        let k = [0xcd; 32];
        assert_eq!(listed_link_name(Some("build"), false, Some(&k)).as_deref(), Some("build"));
        assert_eq!(listed_link_name(None, false, None), None);
    }

    /// A link listed by its key name carries the name its presence said; a
    /// link that proved a name carries none.
    #[test]
    fn a_key_named_link_carries_the_name_it_said() {
        use super::said_name;
        use serde_json::json;
        assert_eq!(said_name(None, &json!({"name": "runner"}), "x"), json!("runner"));
        assert_eq!(said_name(None, &json!({}), "runner"), json!("runner"));
        assert_eq!(said_name(None, &json!({"name": " "}), ""), serde_json::Value::Null);
        assert_eq!(said_name(Some("studio"), &json!({"name": "runner"}), "runner"), serde_json::Value::Null);
    }
}

#[cfg(test)]
mod reap_bootstrap_tests {
    use super::*;

    /// A warm bootstrap whose peer never answered gets the typed miss, so
    /// ssh falls back to a cold bootstrap, and its silent link is dropped.
    /// Before, the reaper closed the socket with no reply, and the client
    /// read that as an unreadable answer from "a different version".
    #[tokio::test]
    async fn an_unanswered_bootstrap_is_answered_with_the_miss_and_its_link_dropped() {
        let (daemon_end, mut client_end) = control::ControlStream::pair().await.unwrap();
        let (live_end, _live_client) = control::ControlStream::pair().await.unwrap();
        let now = filament_transport::clock::Instant::now();
        let mut pending: PendingBootstraps = HashMap::new();
        pending.entry("silent".into()).or_default().push((daemon_end, now - Duration::from_secs(1)));
        pending.entry("waiting".into()).or_default().push((live_end, now + Duration::from_secs(60)));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        reap_warm_bootstraps(&mut pending, &tx);
        let line = tokio::time::timeout(Duration::from_secs(5), tunlion_client::read_line(&mut client_end, 4096))
            .await
            .expect("the reaper answers, not only closes")
            .expect("a reply line");
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v, control::miss_reply(BOOTSTRAP_LINK_SILENT));
        assert_eq!(v["miss"], true);
        match rx.try_recv() {
            Ok(net::Ev::DropLink(pid)) => assert_eq!(pid, "silent"),
            _ => panic!("the silent link is dropped"),
        }
        assert!(rx.try_recv().is_err(), "a link still within its deadline is kept");
        assert!(pending.contains_key("waiting") && !pending.contains_key("silent"));
    }
}
