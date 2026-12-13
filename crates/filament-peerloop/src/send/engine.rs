//! The one-shot sender engine used by the library surface.
//!
//! This is the send-side counterpart of `recv::dispatch`: it drives the real
//! `Conn`, `Session`, `Ceremony`, `filament-proto` control messages and the
//! shared [`crate::send::stream::stream_one`] byte loop. It deliberately keeps
//! the command surface (argument parsing, terminals, fleet brokering, daemon
//! warm links) out: those are CLI policy. What it does own is the one-shot code
//! and known-device transfer, its code registration, expiry and cancellation.
//!
//! Honest scope: this is a one-shot sender. It does not resume after a link
//! loss, does not use fleet rendezvous, and does not spawn a process. A failure
//! is a typed failure; a success means a receiver's whole-file `delivery-ack`
//! landed (or, only for a source with no digest, that every byte was written
//! and acknowledged at the transport).

use crate::send::gate::{
    admit_delivery_ack, admit_file_decline, adopt_wants_active, code_answer_admitted,
    code_peer_event_allowed, AnswerEffect, CodePeerEvent,
};
use crate::conn::Conn;
use crate::driver::{Cancellation, DriverOutcome};
use crate::host::{HostServices, LogSink};
use crate::present::Presentation;
use crate::recv::dispatch::proof_for;
use crate::recv::identity::IdentityService;
use crate::send::ceremony::{pair_v2_caps, Ceremony, Inbound as PakeInbound};
use crate::send::source::{as_source_read, head_hash, source_digest};
use crate::session::Session;
use anyhow::Result;
use filament_id::IntroScope;
use filament_pair::words;
use filament_proto as protocol;
use filament_transfer::Outgoing;
use filament_transport::direct;
use filament_transport::net::{self, Ev, Transport};
use filament_transport::TransportContext;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use filament_transport::clock::Instant;
use std::time::Duration;
use tokio::sync::mpsc;

/// The code's own lifetime, matching the server's `pair-create` TTL.
const CODE_TTL: Duration = Duration::from_secs(600);
/// How long a code sender waits for a claim before it gives up.
const CLAIM_WINDOW: Duration = Duration::from_secs(600);
/// How long after the last byte a receiver may take to return its ack.
const ACK_WAIT: Duration = Duration::from_secs(15);
const ACK_REPROBE: Duration = Duration::from_secs(5);
const PAKE_GRACE: Duration = Duration::from_secs(60);
/// After a claim/established link, the transfer may legitimately outlive the
/// code's TTL. This is an idle/progress bound, not a code-expiry bound.
const POST_CLAIM_IDLE: Duration = Duration::from_secs(900);

/// How this send finds its one receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendMode {
    /// Mint a one-time code and wait for its claimer.
    Code { word: Option<String> },
    /// A known, paired device by petname.
    Device { name: String },
}

/// One one-shot send request. Paths are regular files; directories/stdin remain
/// CLI concerns in this slice.
#[derive(Clone, Debug)]
pub struct SendRequest {
    pub server: String,
    pub paths: Vec<PathBuf>,
    pub name: Option<String>,
    pub mode: SendMode,
    pub relay: bool,
    pub timeout: Option<u64>,
    pub display_name: String,
    pub uid: String,
}

/// The host seams this engine needs. The CLI and Core each supply their own
/// explicit implementation; there is no process-global lookup here.
/// Called exactly once, when the signaling server has allocated the code.
pub type CodeNotify = Box<dyn Fn(CodeInfo) + Send + 'static>;

pub struct SendPorts {
    pub host: Arc<dyn HostServices>,
    pub identity: Arc<IdentityService>,
    pub log: Arc<dyn LogSink>,
    pub present: Arc<dyn Presentation>,
    pub transport_context: TransportContext,
}

/// What a successful code allocation tells its caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeInfo {
    pub code: String,
    pub expires_in_secs: u64,
}

/// One file's transfer fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentFile {
    pub name: String,
    pub stored_name: Option<String>,
    pub bytes: u64,
    pub sha256: Option<String>,
    pub delivered: bool,
}

/// What the engine did. `code` is set only for [`SendMode::Code`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendSummary {
    pub code: Option<String>,
    pub expires_in_secs: Option<u64>,
    pub files: Vec<SentFile>,
    pub bytes: u64,
}

/// The failure classes a caller maps to its own exit vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendFailureKind {
    Usage,
    Unreachable,
    Denied,
    Partial,
    Interrupted,
    Refused,
    Engine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendFailure {
    pub kind: SendFailureKind,
    pub message: String,
}

impl std::fmt::Display for SendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for SendFailure {}

impl SendFailure {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            kind: SendFailureKind::Usage,
            message: message.into(),
        }
    }
    fn unreachable(message: impl Into<String>) -> Self {
        Self {
            kind: SendFailureKind::Unreachable,
            message: message.into(),
        }
    }
    fn denied(message: impl Into<String>) -> Self {
        Self {
            kind: SendFailureKind::Denied,
            message: message.into(),
        }
    }
    fn partial(message: impl Into<String>) -> Self {
        Self {
            kind: SendFailureKind::Partial,
            message: message.into(),
        }
    }
    fn interrupted(message: impl Into<String>) -> Self {
        Self {
            kind: SendFailureKind::Interrupted,
            message: message.into(),
        }
    }
    fn refused(message: impl Into<String>) -> Self {
        Self {
            kind: SendFailureKind::Refused,
            message: message.into(),
        }
    }
    fn engine(message: impl Into<String>) -> Self {
        Self {
            kind: SendFailureKind::Engine,
            message: message.into(),
        }
    }
}

/// The claim window (and the code's TTL) applies only until someone claims the
/// code. After that a slow or large transfer must not be aborted as expired.
fn claim_expired(
    code_used: bool,
    now: Instant,
    claim_deadline: Instant,
    code_deadline: Option<Instant>,
) -> bool {
    !code_used && (now >= claim_deadline || code_deadline.is_some_and(|d| now >= d))
}

fn internal(error: impl std::fmt::Display) -> SendFailure {
    SendFailure::engine(error.to_string())
}

fn build_outgoing(request: &SendRequest, log: &dyn LogSink) -> Result<Vec<Outgoing>, SendFailure> {
    if request.paths.is_empty() {
        return Err(SendFailure::usage(
            "nothing to send; pass at least one regular file",
        ));
    }
    let single = request.paths.len() == 1;
    let mut outgoing = Vec::with_capacity(request.paths.len());
    for (i, path) in request.paths.iter().enumerate() {
        let meta = std::fs::metadata(path).map_err(|e| {
            SendFailure::usage(format!(
                "cannot send '{}': {} (a local file problem; nothing was sent)",
                path.display(),
                e
            ))
        })?;
        if !meta.is_file() {
            return Err(SendFailure::usage(format!(
                "cannot send '{}': not a regular file (nothing was sent)",
                path.display()
            )));
        }
        let full = source_digest(&path.display().to_string(), &meta)
            .map_err(|failure| SendFailure::usage(failure.message))?;
        let name = request.name.clone().filter(|_| single).unwrap_or_else(|| {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string())
        });
        let sid = (i + 1) as u32;
        let out = Outgoing {
            id: format!("{}-{}", request.uid, sid),
            sid,
            name: name.clone(),
            size: meta.len(),
            head: head_hash(path),
            full: Some(full),
            path: path.clone(),
            temp: false,
            accepted_once: false,
            sent: false,
            acked: false,
            declined: false,
            done: false,
            stream_started: None,
            stream_bytes: 0,
        };
        log.say(&format!(
            "send: {} ({})",
            out.name,
            crate::present::human(out.size)
        ));
        outgoing.push(out);
    }
    Ok(outgoing)
}

fn code_partner(
    latched: Option<&str>,
    from: &str,
    is_msg: bool,
    addressed: Option<bool>,
    code_claimed: bool,
) -> Partner {
    match latched {
        Some(p) if p == from => Partner::Ours,
        Some(_) => Partner::NotOurs,
        None => {
            let ours = match addressed {
                Some(mine) => mine,
                None => code_claimed,
            };
            if ours && is_msg {
                Partner::Latch
            } else {
                Partner::NotOurs
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Partner {
    Ours,
    Latch,
    NotOurs,
}

/// May a link carry the transfer yet? A code ceremony, a direct link (born
/// verified by the pair-secret key) and a LAN link (authenticated device
/// reservation) may; anything that only matched a roster channel hash must
/// first PROVE the pairing secret over this link's fingerprints. This is the
/// whole gate: a channel is a dial hint, never identity.
fn may_carry(use_code: bool, direct: bool, lan: bool, proven: bool) -> bool {
    use_code || direct || lan || proven
}

/// Is `offered` the peer's proof of the pairing secret over THIS link? The MAC
/// covers the prover's uid and both DTLS fingerprints, so a proof made for
/// another link, or by a session that does not hold the secret, does not match.
pub fn peer_proof_ok(
    secret: &str,
    peer_uid: &str,
    my_uid: &str,
    my_fp: &str,
    their_fp: &str,
    offered: &str,
) -> bool {
    crate::recv::dispatch::mac_eq(
        offered,
        &proof_for(secret, peer_uid, peer_uid, my_uid, my_fp, their_fp),
    )
}

async fn offer_unfinished(
    outgoing: &Arc<tokio::sync::Mutex<Vec<Outgoing>>>,
    t: &Arc<dyn Transport>,
) -> Result<(), SendFailure> {
    let offers = {
        let out = outgoing.lock().await;
        out.iter()
            .filter(|o| !o.done)
            .map(|o| {
                protocol::offer_msg(
                    &o.id,
                    o.sid,
                    &o.name,
                    o.size,
                    o.head.as_deref(),
                    o.full.as_deref(),
                    o.accepted_once,
                )
            })
            .collect::<Vec<_>>()
    };
    let count = offers.len();
    for offer in offers {
        t.send_control(&offer).await.map_err(internal)?;
    }
    Ok(())
}

/// Drive one one-shot send. The caller owns the cancellation latch and turns
/// [`Cancellation`] into its own interrupted result.
///
/// Teardown is part of the dispatch, not a side effect of dropping handles:
/// when this returns (success, typed failure, or cancellation) the transfer
/// tasks are joined, the peer links are force-closed, and the signaling
/// websocket is closed and its reader and forwarder tasks are awaited. A
/// stopped send must not leave a live socket behind for the server to time
/// out.
pub async fn drive(
    request: SendRequest,
    ports: SendPorts,
    code_notify: Option<CodeNotify>,
    cancel: &Cancellation,
) -> Result<SendSummary, SendFailure> {
    if cancel.is_cancelled() {
        return Err(SendFailure::interrupted("the send was cancelled"));
    }
    let outgoing = Arc::new(tokio::sync::Mutex::new(build_outgoing(
        &request,
        ports.log.as_ref(),
    )?));
    // Resolve a known device BEFORE any network work: an unknown petname is a
    // usage error, not "the server is unreachable".
    let known_target: Option<(String, String)> = match &request.mode {
        SendMode::Device { name } => ports
            .host
            .devices_load()
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                SendFailure::usage(format!(
                    "send to '{name}': no known device by that name; pair it first"
                ))
            })
            .map(Some)?,
        SendMode::Code { .. } => None,
    };

    let room = match cancel
        .run(net::fetch_auto_room(
            &ports.transport_context,
            &request.server,
        ))
        .await
    {
        DriverOutcome::Cancelled => return Err(SendFailure::interrupted("the send was cancelled")),
        DriverOutcome::Returned(result) => result.map_err(|error| {
            SendFailure::unreachable(format!("the signaling server is unreachable: {error}"))
        })?,
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<Ev>();
    // The OWNING handle, so teardown can cancel and await both the socket
    // reader and the event forwarder. The detached compatibility adapter
    // leaves a reader task holding the TCP connection after the dispatch
    // returns, which is exactly a send that `stop` reports stopped while the
    // server still sees it connected.
    let signaling = match cancel
        .run(net::connect_signaling_owned(
            &ports.transport_context,
            &request.server,
            tx.clone(),
        ))
        .await
    {
        DriverOutcome::Cancelled => return Err(SendFailure::interrupted("the send was cancelled")),
        DriverOutcome::Returned(result) => result.map_err(|error| {
            SendFailure::unreachable(format!("the signaling server is unreachable: {error}"))
        })?,
    };
    let sio = signaling.client().clone();
    let mut sess = Session::new(&request.display_name, &request.uid);
    sess.room = Some(room.clone());
    sess.emit(
        &sio,
        "join",
        json!({ "room": room, "name": request.display_name, "uid": request.uid }),
    )
    .await;

    let mut conn = Conn::for_command(
        ports.transport_context.clone(),
        &request.server,
        sio.clone(),
        tx.clone(),
        request.uid.clone(),
        request.relay,
        None,
        false,
        direct::direct_enabled(),
        ports.log.clone(),
        ports.host.clone(),
    );

    let mut stream_tasks = crate::send::stream::StreamTasks::default();
    let result = match cancel
        .run(drive_over(
            &request,
            &ports,
            code_notify,
            cancel,
            &sio,
            &tx,
            &mut sess,
            &mut rx,
            &mut conn,
            &mut stream_tasks,
            outgoing,
            known_target,
        ))
        .await
    {
        DriverOutcome::Cancelled => Err(SendFailure::interrupted("the send was cancelled")),
        DriverOutcome::Returned(result) => result,
    };

    // Honest teardown on every exit path. Transfer tasks are aborted and
    // joined first: they write to the links closed below. `close_links_for_exit`
    // then drops the WebRTC/QUIC transports, and `Signaling::shutdown` sends the
    // Socket.IO disconnect, closes the websocket, and joins the reader and
    // forwarder. The forwarder's own timeout bounds a peer that ignores Close.
    for task in stream_tasks.drain() {
        task.abort();
        let _ = task.await;
    }
    conn.close_links_for_exit();
    let _ = tokio::time::timeout(Duration::from_secs(3), signaling.shutdown()).await;
    result
}

/// The connected half of [`drive`]: everything after the signaling socket
/// exists, so the caller can always tear that socket down.
#[allow(clippy::too_many_arguments)]
async fn drive_over(
    request: &SendRequest,
    ports: &SendPorts,
    mut code_notify: Option<CodeNotify>,
    cancel: &Cancellation,
    sio: &filament_signal::Client,
    tx: &mpsc::UnboundedSender<Ev>,
    sess: &mut Session,
    rx: &mut mpsc::UnboundedReceiver<Ev>,
    conn: &mut Conn,
    stream_tasks: &mut crate::send::stream::StreamTasks,
    outgoing: Arc<tokio::sync::Mutex<Vec<Outgoing>>>,
    known_target: Option<(String, String)>,
) -> Result<SendSummary, SendFailure> {
    let use_code = matches!(request.mode, SendMode::Code { .. });

    let mut send_words = String::new();
    let mut send_nameplate = String::new();
    if let Some((name, secret)) = &known_target {
        conn.to_filter = None;
        sess.channels = vec![crate::recv::store::channel_of(secret)];
        sess.emit(
            &sio,
            "subscribe",
            json!({ "channels": [crate::recv::store::channel_of(secret)] }),
        )
        .await;
        ports.log.say(&format!(
            "  waiting for known device {}",
            ports.log.paint(crate::host::Tone::Bold, name)
        ));
    } else if let SendMode::Code { word } = &request.mode {
        send_words = match word {
            Some(w) => {
                let (words, _np) = filament_pair::split_chosen_code(&filament_pair::norm_code(w));
                if let Err(why) = words::validate_chosen_password(&words, &request.display_name) {
                    return Err(SendFailure::usage(format!("'{w}' is too weak: {why}")));
                }
                words
            }
            None => words::mint_words(),
        };
        send_nameplate = words::mint_nameplate();
        sio.emit(
            "pair-create",
            json!({ "nameplate": send_nameplate, "v": 2 }),
        )
        .await
        .ok();
    }

    let mut send_cer: Option<Ceremony> = use_code.then(|| {
        Ceremony::new(
            &send_words,
            &send_nameplate,
            pair_v2_caps(),
            IntroScope::Device.to_byte(),
        )
    });
    let mut pake_peer: Option<String> = None;
    let mut pake_done = !use_code;
    let mut pake_deadline: Option<Instant> = None;
    let mut pake_heard: HashSet<String> = HashSet::new();
    let mut code_used = !use_code && known_target.is_none();
    // A known device whose key proves itself (a browser) is sent to only on a
    // link that proved that key: the pair secret that finds it is readable by
    // its page, the key is not.
    let mut key_gate = known_target
        .as_ref()
        .and_then(|(name, _)| KeyGate::for_record(ports.host.as_ref(), name));
    let mut code_info: Option<CodeInfo> = None;
    let mut code_deadline: Option<Instant> = None;
    let mut code_sent_to_caller = false;
    // The caller's timeout bounds the CLAIM (or the wait for a known device),
    // not the transfer that follows. Once a receiver claims/establishes, the
    // code's TTL and this claim bound stop applying.
    let claim_deadline = request
        .timeout
        .filter(|secs| *secs > 0)
        .map(|secs| Instant::now() + Duration::from_secs(secs))
        .unwrap_or_else(|| Instant::now() + CLAIM_WINDOW);
    let mut last_activity = Instant::now();
    // Sender-side path-switch proposal edges: per-peer previous verdict,
    // so the ladder is asked once when the manager verdict enters
    // Suspect/Down, never on a local timer here.
    let mut prev_verdict_bad: HashMap<String, bool> = HashMap::new();
    let mut established = false;
    // Links that have PROVED the target's pairing secret back to us, with the
    // link generation they proved on. A roster channel match only says which
    // link MIGHT be the device: until the peer proves over this link's
    // fingerprints, the link is neither active nor offered a single byte, and a
    // rebuilt link has a new generation that must prove again.
    let mut peer_proven: std::collections::HashMap<String, (u32, u64)> =
        std::collections::HashMap::new();
    let mut sent_all_at: Option<Instant> = None;
    let mut ack_reprobed = false;
    let mut stored: HashMap<String, String> = HashMap::new();
    let source_failed: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));

    loop {
        conn.pump_builds();
        if cancel.is_cancelled() {
            return Err(SendFailure::interrupted("the send was cancelled"));
        }
        let all_done = {
            let out = outgoing.lock().await;
            out.iter().all(|o| o.done)
        };
        if all_done {
            break;
        }
        if claim_expired(
            code_used || established,
            Instant::now(),
            claim_deadline,
            code_deadline,
        ) {
            return Err(SendFailure::unreachable(if use_code {
                "the transfer code expired before it was claimed; nothing was sent".to_string()
            } else {
                format!(
                    "'{}' did not appear on the server in time; nothing was sent",
                    known_target
                        .as_ref()
                        .map(|(n, _)| n.as_str())
                        .unwrap_or("the device")
                )
            }));
        }
        if !all_done && (established || conn.active.is_some()) {
            // Proposal trigger is the link verdict, not a local timer: when
            // the manager verdict for the claim/active peer enters Suspect
            // (ack silence past the suspect bound) or Down, the sender -
            // holder of the transfer state - proposes the switch through
            // the correction ladder. Edge-triggered per peer: one proposal
            // per verdict entry; the receiver parks and answers, and data
            // moves only on its resume acknowledgement.
            let mut pids: Vec<String> = Vec::new();
            if let Some(pid) = &pake_peer {
                pids.push(pid.clone());
            }
            if let Some(pid) = &conn.active {
                if !pids.contains(pid) {
                    pids.push(pid.clone());
                }
            }
            let mut edge_pids: Vec<String> = Vec::new();
            for pid in &pids {
                let bad = matches!(
                    conn.link_liveness(pid),
                    crate::link_manager::liveness::Liveness::Suspect
                        | crate::link_manager::liveness::Liveness::Down
                );
                let prev_bad = prev_verdict_bad.get(pid).copied().unwrap_or(false);
                if bad && !prev_bad {
                    edge_pids.push(pid.clone());
                }
                prev_verdict_bad.insert(pid.clone(), bad);
            }
            if !edge_pids.is_empty() {
                let mut proposed = false;
                for pid in &edge_pids {
                    if !matches!(
                        conn.correct_stall(pid).await,
                        crate::conn::Rung::Exhausted
                    ) {
                        proposed = true;
                    }
                }
                if !proposed {
                    let out = outgoing.lock().await;
                    let confirmed = out.iter().filter(|o| o.acked).count();
                    let total = out.len();
                    return Err(SendFailure::unreachable(format!(
                        "the receiver stopped making progress after claiming; {confirmed}/{total} file(s) confirmed"
                    )));
                }
            }
        }
        if (code_used || established) && !all_done && last_activity.elapsed() >= POST_CLAIM_IDLE {
            let out = outgoing.lock().await;
            let confirmed = out.iter().filter(|o| o.acked).count();
            let total = out.len();
            return Err(SendFailure::unreachable(format!(
                "the receiver stopped making progress for {}s after claiming; {confirmed}/{total} file(s) confirmed",
                POST_CLAIM_IDLE.as_secs()
            )));
        }
        // A direct attempt that timed out without an authenticated QUIC
        // connection falls back to the WebRTC establish. The CLI loop does this
        // every iteration; without it a failed direct promote would strand the
        // code receiver.
        for (pid, info, (name, secret)) in conn.expired_direct() {
            conn.note_binding(&pid, (name.clone(), secret.clone()));
            conn.establish_as(info, None).await.map_err(|error| {
                SendFailure::engine(format!(
                    "direct fallback establish failed for {pid}: {error}"
                ))
            })?;
            if let Some(link) = conn.link_mut(&pid) {
                link.expected_secret = Some((name, secret));
            }
            if conn.to_filter.is_none() && conn.active.is_none() {
                conn.note_active(&pid);
            }
        }
        // Code ceremony progression: relay our element, then our confirmation.
        if let (Some(cer), Some(pid)) = (send_cer.as_mut(), pake_peer.clone()) {
            if let Some(data) = cer.take_msg_payload() {
                sio.emit("signal", json!({ "to": pid, "data": data }))
                    .await
                    .ok();
            }
            if cer.has_k() {
                if let Some(l) = conn.link(&pid) {
                    if let Some((my_fp, their_fp)) = match &l.peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    } {
                        if let Some(data) = cer.take_confirm_payload(&my_fp, &their_fp) {
                            sio.emit("signal", json!({ "to": pid, "data": data }))
                                .await
                                .ok();
                        }
                    }
                }
            }
        }
        if !pake_done {
            if let Some(deadline) = pake_deadline {
                if Instant::now() > deadline {
                    if pake_peer.is_some() {
                        return Err(SendFailure::refused(
                            "the receiver started the encrypted handshake but did not finish it; ask for a fresh code",
                        ));
                    }
                    if !pake_heard.is_empty() {
                        pake_deadline = None;
                    } else {
                        return Err(SendFailure::refused(
                            "the other device uses an older version and cannot receive securely over a code",
                        ));
                    }
                }
            }
        }
        // Wait for the whole-file ack before calling a full-digest file done.
        let (all_sent, all_acked) = {
            let out = outgoing.lock().await;
            (
                out.iter().all(|o| o.sent),
                out.iter().all(|o| o.acked || o.full.is_none()),
            )
        };
        if all_sent && !all_acked {
            if sent_all_at.is_none() {
                sent_all_at = Some(Instant::now());
            }
            let elapsed = sent_all_at.unwrap().elapsed();
            if elapsed >= ACK_WAIT && !ack_reprobed {
                ack_reprobed = true;
                sent_all_at = Some(Instant::now());
                if let Some(t) = conn.transport() {
                    let out = outgoing.lock().await;
                    for o in out.iter().filter(|o| !o.acked) {
                        let _ = t.send_control(&protocol::end_msg(&o.id, o.sid)).await;
                    }
                }
            } else if elapsed >= ACK_WAIT + ACK_REPROBE {
                let out = outgoing.lock().await;
                let confirmed = out.iter().filter(|o| o.acked).count();
                let unconfirmed = out.len().saturating_sub(confirmed);
                let message = format!(
                    "delivery not confirmed: {confirmed} file(s) confirmed, {unconfirmed} sent but never delivery-acked by the receiver"
                );
                return Err(if confirmed > 0 {
                    SendFailure::partial(message)
                } else {
                    SendFailure::unreachable(message)
                });
            }
        }
        let ev = tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                sess.tick(&sio).await;
                conn.reap_deferred();
                None
            }
            ev = crate::recv::events::next_ev(rx, conn, false) => {
                ev.map_err(internal)?
            }
        };
        let Some(ev) = ev else { continue };
        last_activity = Instant::now();
        let ev = match conn.stage_event(ev) { Some((ev, _)) => ev, None => continue };
        // A spent code authenticates only its ceremony peer, never a new room
        // member claiming the same install UID after the receiver disappears.
        if use_code {
            match &ev {
                Ev::Control(pid, _)
                    if !code_peer_event_allowed(
                        use_code,
                        pake_done,
                        pake_peer.as_deref(),
                        pid,
                        CodePeerEvent::Control,
                    ) =>
                {
                    continue
                }
                Ev::ChannelReady(pid, _)
                    if !code_peer_event_allowed(
                        use_code,
                        pake_done,
                        pake_peer.as_deref(),
                        pid,
                        CodePeerEvent::Channel,
                    ) =>
                {
                    continue
                }
                _ => {}
            }
        }
        match ev {
            Ev::Welcome(v) => {
                if let Some(id) = v["id"].as_str() {
                    conn.my_id = id.to_string();
                }
                if let Some(peers) = v["peers"].as_array() {
                    for p in peers {
                        if !code_peer_event_allowed(
                            use_code,
                            pake_done,
                            pake_peer.as_deref(),
                            p["id"].as_str().unwrap_or_default(),
                            CodePeerEvent::Adoption,
                        ) {
                            if let Some(ceremony) = pake_peer.as_deref() {
                                let _ = conn.code_reconnect_kept(ceremony, p["uid"].as_str());
                            }
                            continue;
                        }
                        conn.maybe_adopt(p, adopt_wants_active(code_used, use_code, pake_done))
                            .await
                            .map_err(internal)?;
                    }
                }
                sess.invalidate();
            }
            Ev::Synced(v) => {
                let synced = sess.on_synced(&v);
                if let Some(w) = sess.take_channel_warning() {
                    ports.log.critical(&w);
                }
                if let Some(roster) = synced {
                    for p in &roster.peers {
                        if !code_peer_event_allowed(
                            use_code,
                            pake_done,
                            pake_peer.as_deref(),
                            p["id"].as_str().unwrap_or_default(),
                            CodePeerEvent::Adoption,
                        ) {
                            if let Some(ceremony) = pake_peer.as_deref() {
                                let _ = conn.code_reconnect_kept(ceremony, p["uid"].as_str());
                            }
                            continue;
                        }
                        conn.maybe_adopt_from(
                            p,
                            adopt_wants_active(code_used, use_code, pake_done),
                            crate::AdoptSource::Digest,
                        )
                        .await
                        .map_err(internal)?;
                    }
                }
            }
            Ev::PairOk(v) => {
                let ttl = v["ttl"].as_u64().unwrap_or(CODE_TTL.as_secs());
                let expires = code_expiry_secs(ttl, claim_deadline);
                let code = format!("{send_words}-{send_nameplate}");
                ports.log.say("");
                ports.log.say(&format!(
                    "  code   {}",
                    ports.log.paint(crate::host::Tone::Brand, &code)
                ));
                ports.log.say("");
                code_deadline = Some(Instant::now() + Duration::from_secs(expires));
                code_info = Some(CodeInfo {
                    code: code.clone(),
                    expires_in_secs: expires,
                });
                if !code_sent_to_caller {
                    code_sent_to_caller = true;
                    if let Some(notify) = code_notify.take() {
                        notify(code_info.clone().expect("just set"));
                    }
                }
            }
            Ev::PairCode(_) => {
                return Err(SendFailure::refused(
                    "the server returned a legacy transfer code; update the server",
                ));
            }
            Ev::PairError(v) => {
                if use_code && v["error"].as_str() == Some("taken") {
                    send_nameplate = words::mint_nameplate();
                    if let Some(cer) = send_cer.as_mut() {
                        cer.restart(&send_words, &send_nameplate);
                    }
                    sio.emit(
                        "pair-create",
                        json!({ "nameplate": send_nameplate, "v": 2 }),
                    )
                    .await
                    .ok();
                    continue;
                }
                return Err(SendFailure::refused(format!(
                    "code allocation failed: {}",
                    v["error"].as_str().unwrap_or("unknown error")
                )));
            }
            Ev::PairUsed(_) => {
                code_used = true;
                // The code did its job. A late claimer or a slow/large transfer
                // must not be aborted by the code's TTL or the claim timeout.
                code_deadline = None;
                last_activity = Instant::now();
                ports.log.say("code claimed, connecting...");
            }
            Ev::PeerJoined(v) => {
                if !code_peer_event_allowed(
                    use_code,
                    pake_done,
                    pake_peer.as_deref(),
                    v["id"].as_str().unwrap_or_default(),
                    CodePeerEvent::Adoption,
                ) {
                    continue;
                }
                conn.maybe_adopt(&v, adopt_wants_active(code_used, use_code, pake_done))
                    .await
                    .map_err(internal)?;
            }
            Ev::KnownPeer(v) => {
                if let Some((name, secret)) = &known_target {
                    if v["channel"].as_str()
                        == Some(crate::recv::store::channel_of(secret).as_str())
                    {
                        let pid = v["id"].as_str().unwrap_or_default().to_string();
                        conn.start_direct(&pid, name, secret).await;
                        conn.maybe_adopt(&v, true).await.map_err(internal)?;
                        if let Some(l) = conn.link_mut(&pid) {
                            l.expected_secret = Some((name.clone(), secret.clone()));
                        }
                    }
                }
            }
            Ev::Signal(v) => {
                let from = v["from"].as_str().unwrap_or_default().to_string();
                // A spent code talks only to the peer its PAKE ceremony
                // confirmed. A replacement sid's signals must not build a link
                // or reset the send's rejoin window (see send_cmd's twin).
                if use_code && pake_done && pake_peer.as_deref() != Some(from.as_str()) {
                    continue;
                }
                if conn.stage_signal(&v) { continue; }
                let data = v["data"].clone();
                if data["type"].as_str() == Some("not-recognized") {
                    return Err(SendFailure::denied(format!(
                        "'{}' refused this send: it no longer recognizes this device",
                        known_target
                            .as_ref()
                            .map(|(n, _)| n.as_str())
                            .unwrap_or("the peer")
                    )));
                }
                if data["type"].as_str() == Some("transport-offer") {
                    let cands: Vec<String> = data["addrs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let srflx = data["srflx"].as_str().map(String::from);
                    let public = data["server_public"].as_str().map(String::from);
                    let proto = data["proto"].as_u64().unwrap_or(1).clamp(1, 255) as u8;
                    if !conn.direct_pending.contains_key(&from) {
                        if let Some((name, secret)) = known_target.as_ref() {
                            conn.start_direct(&from, name, secret).await;
                        }
                    }
                    if conn.direct_pending.contains_key(&from) {
                        conn.on_transport_offer(&from, cands, srflx, public, proto);
                    } else {
                        let ch = data["ch"].as_str().map(String::from);
                        conn.buffer_offer(&from, (cands, srflx, public, proto, ch));
                    }
                    continue;
                }
                if matches!(
                    data["type"].as_str(),
                    Some("pake-msg") | Some("pake-confirm") | Some("pake-refused")
                ) {
                    if let Some(cer) = send_cer.as_mut() {
                        pake_heard.insert(from.clone());
                        match code_partner(
                            pake_peer.as_deref(),
                            &from,
                            data["type"].as_str() == Some("pake-msg"),
                            crate::send::ceremony::addressed_to(&data, &send_nameplate),
                            code_used,
                        ) {
                            Partner::Ours => {}
                            Partner::Latch => {
                                pake_peer = Some(from.clone());
                                pake_deadline = Some(Instant::now() + PAKE_GRACE);
                                ports.log.say("  authenticating...");
                            }
                            Partner::NotOurs => continue,
                        }
                        let fps = match conn.link(&from).and_then(|l| l.peer.as_ref()) {
                            Some(peer) => peer.fingerprints().await,
                            None => None,
                        };
                        let fp_ref = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                        match cer.on_signal(&data, fp_ref) {
                            PakeInbound::Consumed => {
                                if let Some(secret) = cer.secret().cloned() {
                                    if !pake_done {
                                        pake_done = true;
                                        code_deadline = None;
                                        last_activity = Instant::now();
                                        ports.log.say("  authenticated, sending");
                                        // Make-before-break: direct QUIC races beside
                                        // the WebRTC link, which starts the transfer
                                        // now; this end leads the handoff if it wins.
                                        let promotion = if cer.peer_supports_direct() {
                                            conn.start_direct_promote(
                                                &from,
                                                &from,
                                                &secret,
                                                crate::conn::PromoteRole::Lead,
                                                cer.peer_supports_handoff(),
                                            )
                                            .await
                                        } else {
                                            crate::conn::Promotion::Retained
                                        };
                                        // The authenticated peer is the target.
                                        conn.active = Some(from.clone());
                                        // The confirmed session: offers and accepts
                                        // check the current link against it.
                                        if let Some((mine, theirs)) = cer.confirmed_fingerprints() {
                                            conn.bind_code_session(&from, (mine, theirs), &secret);
                                        }
                                        conn.rearm_channel_ready(&from, promotion);
                                    }
                                }
                            }
                            PakeInbound::Abort(why) => {
                                // Tell the other side the code did not match, so it ends with
                                // that instead of waiting out its deadline.
                                if let Some(refusal) = cer.take_refusal() {
                                    sio.emit("signal", json!({ "to": from, "data": refusal })).await.ok();
                                }
                                return Err(SendFailure::refused(format!(
                                    "transfer REFUSED: {why}. Nothing was sent; ask for a fresh code"
                                )));
                            }
                            PakeInbound::Ignored => {}
                            // Our confirmation was lost: answer the receiver's re-send.
                            PakeInbound::Reply(reply) => {
                                sio.emit("signal", json!({ "to": from, "data": reply }))
                                    .await
                                    .ok();
                            }
                        }
                        continue;
                    }
                }
                conn.ensure_responder(&from, &data)
                    .await
                    .map_err(internal)?;
                // Stage into a pending build, hold during a pending direct
                // attempt (the offer is sent once per connection), else apply.
                conn.deliver_sdp_signal(&v).await;
            }
            Ev::DirectReady(pid, t, route) => {
                if !matches!(
                    conn.adopt_direct(&pid, t.clone(), route),
                    crate::conn::DirectAdoption::Adopted { .. }
                ) {
                    continue;
                }
                let _ = tx.send(Ev::sourced_channel_ready(pid, t));
            }
            Ev::DirectWorkersReady(pid, workers, primary_source) => {
                conn.accept_workers_ready(&pid, workers, primary_source);
            }
            Ev::DirectUpgradeReady(pid, t, route) => {
                conn.stash_upgrade_standby(&pid, t, route);
            }
            Ev::ChannelReady(pid, t) => {
                conn.mark_ready(&pid, &t, false);
                if !conn.is_active(&pid) && !established && !use_code {
                    // Pair/proof links match on `expected_secret`; a LAN link
                    // matches on its exact authenticated DEVICE reservation while
                    // that binding is still the store's. Target selection only.
                    let proves = known_target
                        .as_ref()
                        .is_some_and(|(n, sec)| conn.link_matches_device(&pid, n, sec));
                    // A direct link is born verified by the pair-secret key, and
                    // a LAN link by its authenticated device reservation. Any
                    // other link only matched a channel hash, so it must prove
                    // before it can carry the transfer.
                    let link = conn.link(&pid);
                    let direct = link.is_some_and(|l| l.direct);
                    let lan = link.is_some_and(|l| l.lan_binding.is_some());
                    // Prove ourselves BEFORE asking for the slot: the proof is
                    // an HMAC over this link, carries no file information, and
                    // a receiver that never bound the link answers only in
                    // response to it. Nothing is offered until it proves back.
                    if proves && !direct && !use_code {
                        let sec = link.and_then(|l| l.expected_secret.clone()).map(|(_, s)| s);
                        if let Some(sec) = sec {
                            // The SAME source the verifier uses: the DTLS peer
                            // fingerprints, not the identity channel binding.
                            let fps = match conn.link(&pid).and_then(|l| l.peer.clone()) {
                                Some(p) => p.fingerprints().await,
                                None => None,
                            };
                            if let Some((my_fp, their_fp)) = fps {
                                if let Some(l) = conn.link(&pid) {
                                    t.send_control(&json!({
                                        "type": "pair-proof",
                                        "mac": proof_for(&sec, &conn.my_uid, &conn.my_uid, l.uid.as_deref().unwrap_or(""), &my_fp, &their_fp),
                                    }))
                                    .await
                                    .map_err(internal)?;
                                }
                            }
                        }
                    }
                    let proven_here = {
                        let epoch = conn.transport_epoch(&pid);
                        epoch.is_some() && peer_proven.get(&pid).copied() == epoch
                    };
                    if proves
                        && (may_carry(use_code, direct, lan, proven_here) || key_gate.is_some())
                    {
                        // A key-possession target (a browser) is claimed only so
                        // the challenge below can be sent; nothing is offered
                        // until that challenge is answered.
                        conn.active = Some(pid.clone());
                    }
                }
                if use_code && !pake_done && code_used && pake_deadline.is_none() {
                    pake_deadline = Some(Instant::now() + PAKE_GRACE);
                }
                if !conn.is_active(&pid) {
                    continue;
                }
                established = true;
                last_activity = Instant::now();
                let is_direct = conn.link(&pid).is_some_and(|l| l.direct);
                if let Some(l) = conn.link(&pid) {
                    if !is_direct {
                        if let Some(sec) = l.expected_secret.as_ref().map(|(_, s)| s.clone()) {
                            if let Some((my_fp, their_fp)) = match &l.peer {
                                Some(p) => p.fingerprints().await,
                                None => None,
                            } {
                                t.send_control(&json!({
                                    "type": "pair-proof",
                                    "mac": proof_for(sec.as_str(), &conn.my_uid, &conn.my_uid, l.uid.as_deref().unwrap_or(""), &my_fp, &their_fp),
                                }))
                                .await
                                .map_err(internal)?;
                            }
                        }
                    }
                }
                if use_code && !is_direct && !pake_done {
                    continue;
                }
                if let Some(gate) = key_gate.as_mut() {
                    let fps = conn.proof_fps(&pid).await;
                    let fps = fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
                    if !gate.proven_on(&pid, fps) {
                        if let Some(challenge) = gate.challenge(&pid, fps) {
                            t.send_control(&challenge).await.map_err(internal)?;
                        }
                        continue;
                    }
                }
                // A code offers only on the link its ceremony confirmed (or that
                // ceremony's own direct promotion), never on a rebuilt one.
                // Offers are bound to the code-authorized link.
                if use_code && !conn.holds_code_authority(&pid).await {
                    if pake_done {
                        return Err(SendFailure::unreachable(
                            "transfer stopped: the connection to the receiver was rebuilt after the code was confirmed, so nothing more is sent on this code. Run the send again for a fresh code",
                        ));
                    }
                    continue;
                }
                // Point of use: whatever made this link active (adoption, a
                // reconnect, a channel match), an unproven channel-bound link
                // carries nothing. A direct link is keyed by the pair secret, a
                // LAN link by its reservation, a code ceremony authenticated the
                // session, and anything else must have passed the peer's proof
                // or the key-possession challenge above.
                let (direct, lan) = conn
                    .link(&pid)
                    .map(|l| (l.direct, l.lan_binding.is_some()))
                    .unwrap_or((false, false));
                let proven_here = {
                    let epoch = conn.transport_epoch(&pid);
                    epoch.is_some() && peer_proven.get(&pid).copied() == epoch
                };
                if !may_carry(use_code, direct, lan, proven_here) {
                    continue;
                }
                offer_unfinished(&outgoing, &t).await?;
            }
            Ev::Control(pid, v) => match v["type"].as_str() {
                Some("path-promote" | "path-promoted" | "path-declined" | "path-stay") => {
                    let _ = conn.on_promote_control(&pid, &v).await;
                }
                Some("identity-nonce-challenge") => {
                    if let Some(t) = conn.transport_of(&pid) {
                        let fps = conn.proof_fps(&pid).await;
                        ports.identity.respond_to_identity_challenge(&t, &v, fps).await;
                    }
                }
                Some("identity-expose" | "identity-unavailable") if key_gate.is_some() => {
                    let fps = conn.proof_fps(&pid).await;
                    let gate = key_gate.as_mut().expect("checked");
                    match gate.answer(&pid, &v, fps.as_ref().map(|(a, b)| (a.as_str(), b.as_str()))) {
                        KeyAnswer::Proven => {
                            // The challenge was answered over this link: the
                            // peer proved the device key, so it may carry now.
                            if let Some(epoch) = conn.transport_epoch(&pid) {
                                peer_proven.insert(pid.clone(), epoch);
                            }
                            if let Some(t) = conn.transport_of(&pid) {
                                established = true;
                                last_activity = Instant::now();
                                offer_unfinished(&outgoing, &t).await?;
                            }
                        }
                        KeyAnswer::Refused(why) => {
                            let name = known_target.as_ref().map(|(n, _)| n.as_str()).unwrap_or("the receiver");
                            return Err(SendFailure::denied(format!(
                                "nothing was sent: '{name}' did not prove the device key it was paired with ({why}). Pair it again"
                            )));
                        }
                        KeyAnswer::Ignored => {}
                    }
                }
                Some("file-accept") => {
                    // Bytes and delivery truth belong to the PROVED target
                    // only; a rebuilt link must prove again.
                    let may = {
                        let (direct, lan) = conn
                            .link(&pid)
                            .map(|l| (l.direct, l.lan_binding.is_some()))
                            .unwrap_or((false, false));
                        let epoch = conn.transport_epoch(&pid);
                        let proven = epoch.is_some() && peer_proven.get(&pid).copied() == epoch;
                        conn.is_active(&pid) && may_carry(use_code, direct, lan, proven)
                    };
                    if !may {
                        continue;
                    }

                    if use_code
                        && !code_answer_admitted("file-accept", conn.holds_code_authority(&pid).await)
                    {
                        continue;
                    }
                    let Some(t) = conn.transport_of(&pid) else {
                        continue;
                    };
                    let workers = conn
                        .link(&pid)
                        .map(|l| l.workers.clone())
                        .unwrap_or_default();
                    let mut transports = vec![t];
                    if !crate::recv::transfer_truth::accept_is_sequential(&v) {
                        transports.extend(workers);
                    }
                    let offset = v["offset"].as_u64().unwrap_or(0);
                    let id = v["id"].as_str().unwrap_or_default().to_string();
                    {
                        let mut out = outgoing.lock().await;
                        if let Some(o) = out.iter_mut().find(|o| o.id == id) {
                            o.accepted_once = true;
                        }
                    }
                    let out = outgoing.clone();
                    let chunk = transports[0].max_payload();
                    let tx2 = tx.clone();
                    let active_sid = conn.active.clone();
                    let source_failed = source_failed.clone();
                    let log = ports.log.clone();
                    let present = ports.present.clone();
                    let stream_id = id.clone();
                    stream_tasks.start(stream_id, |stop| tokio::spawn(async move {
                        let replaced = stop.clone();
                        match crate::send::stream::stream_one(
                            out,
                            transports,
                            id.clone(),
                            offset,
                            chunk,
                            active_sid,
                            tx2.clone(),
                            log,
                            present,
                            stop,
                        )
                        .await
                        {
                            // Replaced by a later accept: the new stream reports.
                            _ if replaced.load(std::sync::atomic::Ordering::SeqCst) => {}
                            Ok(()) => {
                                let _ = tx2.send(Ev::TransferDone(id));
                            }
                            Err(e) => {
                                if let Some(why) = as_source_read(&e) {
                                    if let Ok(mut m) = source_failed.lock() {
                                        m.insert(id.clone(), why);
                                    }
                                }
                                let _ = tx2.send(Ev::TransferFailed {
                                    id,
                                    err: e.to_string(),
                                });
                            }
                        }
                    }));
                }
                Some("file-decline") => {
                    // Bytes and delivery truth belong to the PROVED target
                    // only; a rebuilt link must prove again.
                    let may = {
                        let (direct, lan) = conn
                            .link(&pid)
                            .map(|l| (l.direct, l.lan_binding.is_some()))
                            .unwrap_or((false, false));
                        let epoch = conn.transport_epoch(&pid);
                        let proven = epoch.is_some() && peer_proven.get(&pid).copied() == epoch;
                        conn.is_active(&pid) && may_carry(use_code, direct, lan, proven)
                    };
                    if !may {
                        continue;
                    }

                    let holds = !use_code || conn.holds_code_authority(&pid).await;
                    let id = v["id"].as_str().unwrap_or_default();
                    let why = v["error"].as_str().filter(|e| !e.trim().is_empty());
                    let mut out = outgoing.lock().await;
                    let effect = admit_file_decline(use_code, holds, &mut out[..], id);
                    if let AnswerEffect::Applied { index, .. } = effect {
                        let o = &out[index];
                        if let Some(why) = why {
                            return Err(SendFailure::refused(format!(
                                "{} not delivered: {why}",
                                o.name
                            )));
                        }
                        return Err(SendFailure::denied(format!("declined: {}", o.name)));
                    }
                }
                Some("delivery-ack") => {
                    // Bytes and delivery truth belong to the PROVED target
                    // only; a rebuilt link must prove again.
                    let may = {
                        let (direct, lan) = conn
                            .link(&pid)
                            .map(|l| (l.direct, l.lan_binding.is_some()))
                            .unwrap_or((false, false));
                        let epoch = conn.transport_epoch(&pid);
                        let proven = epoch.is_some() && peer_proven.get(&pid).copied() == epoch;
                        conn.is_active(&pid) && may_carry(use_code, direct, lan, proven)
                    };
                    if !may {
                        continue;
                    }

                    let holds = !use_code || conn.holds_code_authority(&pid).await;
                    let id = v["id"].as_str().unwrap_or_default();
                    let mut out = outgoing.lock().await;
                    if admit_delivery_ack(use_code, holds, &mut out[..], id) == AnswerEffect::Ignored {
                        continue;
                    }
                    if let Some(name) = v["stored"].as_str() {
                        stored.insert(id.to_string(), name.to_string());
                    }
                }
                // The peer proves the pairing secret over THIS link's
                // fingerprints. Only a passing proof makes a channel-bound link
                // the target; anything else stays a dial hint.
                Some("pair-proof") => {
                    let Some((target_name, secret)) = known_target.clone() else { continue };
                    if !conn.link_matches_device(&pid, &target_name, &secret) {
                        continue;
                    }
                    let Some(l) = conn.link(&pid) else { continue };
                    if l.direct || l.lan_binding.is_some() {
                        continue;
                    }
                    let peer_uid = l.uid.clone().unwrap_or_default();
                    // Our own install's proof is not evidence: a self-connect
                    // never names the target.
                    if peer_uid.is_empty()
                        || ports.host.is_self_uid(&conn.my_uid, Some(peer_uid.as_str()))
                    {
                        continue;
                    }
                    // The SAME fingerprint source the prover used.
                    let fps = match &l.peer {
                        Some(p) => p.fingerprints().await,
                        None => None,
                    };
                    let Some((my_fp, their_fp)) = fps else { continue };
                    let Some(offered) = v["mac"].as_str() else { continue };
                    if !peer_proof_ok(&secret, &peer_uid, &conn.my_uid, &my_fp, &their_fp, offered) {
                        continue;
                    }
                    // A provesKey record (a browser) is proved only by the key
                    // challenge: its page can read the pair secret.
                    if !crate::conn::link_proves_recorded_key(
                        ports.host.as_ref(),
                        l,
                        &target_name,
                        Some((my_fp.as_str(), their_fp.as_str())),
                    ) {
                        continue;
                    }
                    if use_code && !conn.holds_code_authority(&pid).await {
                        continue;
                    }
                    if let Some(epoch) = conn.transport_epoch(&pid) {
                        peer_proven.insert(pid.clone(), epoch);
                    }
                    if !conn.is_active(&pid) {
                        conn.active = Some(pid.clone());
                    }
                    if let Some(t) = conn.transport_of(&pid) {
                        established = true;
                        last_activity = Instant::now();
                        offer_unfinished(&outgoing, &t).await?;
                    }
                }
                Some("pair-proof-ack") => {
                    if v["ok"].as_bool() == Some(false) && !use_code {
                        return Err(SendFailure::denied(format!(
                            "'{}' refused this device's identity proof; pair the device again",
                            known_target
                                .as_ref()
                                .map(|(n, _)| n.as_str())
                                .unwrap_or("the receiver")
                        )));
                    }
                }
                // Changes no state here, so there is nothing to gate.
                Some("file-pending") => {}
                Some("link-revoked") => {
                    return Err(SendFailure::denied(
                        "the receiver revoked this device during the send",
                    ));
                }
                other => {}
            },
            Ev::TransferFailed { id, err } => {
                let local = source_failed.lock().ok().and_then(|mut m| m.remove(&id));
                if let Some(why) = local {
                    if let Some(t) = conn.transport() {
                        let _ = t
                            .send_control(&crate::send::source::cancel_msg(
                                &id,
                                0,
                                "",
                                "source unreadable",
                            ))
                            .await;
                    }
                    return Err(SendFailure::usage(why));
                }
                return Err(SendFailure::engine(format!("transfer {id} failed: {err}")));
            }
            Ev::Interrupted => {
                return Err(SendFailure::interrupted("the send was interrupted"));
            }
            Ev::PeerLeft(v) => {
                let pid = v["id"].as_str().unwrap_or_default();
                conn.retire_link(pid, crate::conn::DropReason::PeerGone);
            }
            Ev::PcState(pid, state) => conn.on_pc_state(&pid, &state).await,
            _ => {}
        }
    }
    // The success path joins every transfer it started before reporting the
    // summary; an error/cancel path leaves them to `drive`'s teardown, which
    // aborts and joins the same vector.
    for task in stream_tasks.drain() {
        let _ = task.await;
    }
    let out = outgoing.lock().await;
    let files: Vec<SentFile> = out
        .iter()
        .map(|o| SentFile {
            name: o.name.clone(),
            stored_name: stored.get(&o.id).cloned(),
            bytes: o.size,
            sha256: o.full.clone(),
            delivered: o.acked || o.full.is_none(),
        })
        .collect();
    let bytes = files.iter().map(|f| f.bytes).sum();
    Ok(SendSummary {
        code: code_info.as_ref().map(|c| c.code.clone()),
        expires_in_secs: code_info.as_ref().map(|c| c.expires_in_secs),
        files,
        bytes,
    })
}

fn code_expiry_secs(ttl: u64, claim: Instant) -> u64 {
    ttl.min(claim.saturating_duration_since(Instant::now()).as_secs())
        .max(1)
}

fn no_peer_message(device: Option<&str>, use_code: bool) -> String {
    match (device, use_code) {
        (Some(name), _) => format!("'{name}' did not connect in time; nothing was sent"),
        (None, true) => "no receiver claimed the code in time; nothing was sent".to_string(),
        _ => "no receiver connected in time; nothing was sent".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claimed_code_is_not_expired_by_its_ttl_or_claim_bound() {
        let now = Instant::now();
        let claim = now.checked_sub(Duration::from_secs(1)).unwrap();
        let code = now.checked_sub(Duration::from_secs(1));
        assert!(
            !claim_expired(true, now, claim, code),
            "a claimed code must let the transfer outlive the code TTL"
        );
    }

    #[test]
    fn an_unclaimed_code_expires_at_the_claim_bound_or_ttl() {
        let now = Instant::now();
        let claim = now.checked_sub(Duration::from_secs(1)).unwrap();
        assert!(claim_expired(false, now, claim, None));
        let claim = now + Duration::from_secs(30);
        let code = now.checked_sub(Duration::from_secs(1));
        assert!(claim_expired(false, now, claim, code));
        assert!(!claim_expired(false, now, claim, None));
    }
}

/// The send side of a device whose key proves itself on every link (a
/// browser's record, `provesKey`): offers go only to a link that answered our
/// challenge with that key, bound to the link's DTLS fingerprints (`0x03`),
/// and only while the link still has those fingerprints (a transport rebuilt
/// under the same link id proves again). Pure over its inputs except the
/// challenge nonce.
pub struct KeyGate {
    key: [u8; 32],
    own: [u8; 32],
    /// Per link: the nonce sent and the fingerprints it was sent on.
    nonces: HashMap<String, ([u8; 32], (String, String))>,
    /// The link and fingerprints the key was proven on.
    proven: Option<(String, (String, String))>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyAnswer {
    Proven,
    Refused(String),
    Ignored,
}

impl KeyGate {
    /// The gate for the device recorded as `name`, when its key must be proven.
    pub fn for_record(host: &dyn HostServices, name: &str) -> Option<KeyGate> {
        if !host.device_proves_key(name) {
            return None;
        }
        // Fail closed: a provesKey record without a key, or a sender without
        // one, gates every link shut.
        let key = host.device_cert_for(name).map(|c| c.device_pub).unwrap_or([0; 32]);
        let own = host.device_pubkey_bytes().unwrap_or([0; 32]);
        Some(KeyGate { key, own, nonces: HashMap::new(), proven: None })
    }

    /// Proven on `pid`, with the fingerprints it has now (`fps`: ours, theirs).
    pub fn proven_on(&self, pid: &str, fps: Option<(&str, &str)>) -> bool {
        match (&self.proven, fps) {
            (Some((p, (a, b))), Some(cur)) => p == pid && crate::conn::same_fps((a, b), cur),
            _ => false,
        }
    }

    /// The challenge for link `pid` on fingerprints `fps`: once per link and
    /// fingerprints (a rebuilt transport is challenged again). None while the
    /// fingerprints are unknown.
    pub fn challenge(&mut self, pid: &str, fps: Option<(&str, &str)>) -> Option<Value> {
        let fps = fps?;
        if self.nonces.get(pid).is_some_and(|(_, (a, b))| crate::conn::same_fps((a, b), fps)) {
            return None;
        }
        let mut nonce = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).ok()?;
        self.nonces.insert(pid.to_string(), (nonce, (fps.0.to_string(), fps.1.to_string())));
        Some(json!({
            "type": "identity-nonce-challenge",
            "nonce": hex::encode(nonce),
            "receiver_device_pub": hex::encode(self.own),
            "binding_type": 0x03,
        }))
    }

    /// The peer's answer on `pid` (`identity-expose` or `identity-unavailable`),
    /// with the link's fingerprints now. An answer that cannot be checked yet
    /// (fingerprints unknown, or not the ones challenged on) is not an answer.
    pub fn answer(&mut self, pid: &str, v: &Value, fps: Option<(&str, &str)>) -> KeyAnswer {
        let Some(cur) = fps else { return KeyAnswer::Ignored };
        let Some((nonce, (a, b))) = self.nonces.get(pid) else { return KeyAnswer::Ignored };
        if !crate::conn::same_fps((a, b), cur) || v["nonce"].as_str() != Some(hex::encode(nonce).as_str()) {
            return KeyAnswer::Ignored;
        }
        if v["type"].as_str() == Some("identity-unavailable") {
            return KeyAnswer::Refused("it holds no device key".into());
        }
        if v["binding_type"].as_u64() != Some(0x03) {
            return KeyAnswer::Refused("not a link-bound proof".into());
        }
        match crate::recv::identity::check_expose(v, nonce, Some(self.own), Some(cur)) {
            Ok(cert) if cert.device_pub == self.key => {
                self.proven = Some((pid.to_string(), (cur.0.to_string(), cur.1.to_string())));
                KeyAnswer::Proven
            }
            Ok(_) => KeyAnswer::Refused("it answered with another key".into()),
            Err(why) => KeyAnswer::Refused(why.to_string()),
        }
    }
}

/// A send to a browser's record goes only to a link that proved its key: the
/// pair secret alone (which the page can read) receives nothing.
#[cfg(test)]
mod key_gate_tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::path::PathBuf;

    const BROWSER_KEY: &str = include_str!("../../../../proofs/browser_key_vectors.json");

    struct Records {
        cert: filament_id::DeviceCert,
        proves_key: bool,
        own: [u8; 32],
    }

    impl HostServices for Records {
        fn settings_get_str(&self, key: &str) -> Option<String> { crate::host::NoHost.settings_get_str(key) }
        fn devices_load(&self) -> Vec<(String, String)> { Vec::new() }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool { crate::host::NoHost.is_self_uid(a, b) }
        fn rejoin_unwarned(&self) -> Duration { crate::host::NoHost.rejoin_unwarned() }
        fn relay_banner(&self) -> String { crate::host::NoHost.relay_banner() }
        fn relay_forbidden(&self) -> bool { crate::host::NoHost.relay_forbidden() }
        fn channel_of(&self, secret: &str) -> String { crate::host::NoHost.channel_of(secret) }
        fn roster_snapshot_json(&self) -> Option<String> { None }
        fn fleet_rv_present(&self) -> bool { false }
        fn config_dir(&self) -> PathBuf { PathBuf::new() }
        fn device_cert_for(&self, name: &str) -> Option<filament_id::DeviceCert> {
            (name == "browser").then(|| self.cert.clone())
        }
        fn device_proves_key(&self, name: &str) -> bool { name == "browser" && self.proves_key }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> { Some(self.own) }
    }

    fn vector() -> (Value, Ed25519KeyPair, Records) {
        let d: Value = serde_json::from_str(BROWSER_KEY).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&hex::decode(d["pkcs8"].as_str().unwrap()).unwrap()).unwrap();
        let cert = filament_id::DeviceCert::from_json(&d["cert"]).unwrap();
        let own: [u8; 32] = hex::decode(d["receiver_device_pub"].as_str().unwrap()).unwrap().try_into().unwrap();
        assert_eq!(kp.public_key().as_ref(), &cert.device_pub[..]);
        (d, kp, Records { cert, proves_key: true, own })
    }

    fn answer(d: &Value, kp: &Ed25519KeyPair, cert: &filament_id::DeviceCert, ch: &Value, fps: (&str, &str)) -> Value {
        let nonce: [u8; 32] = hex::decode(ch["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
        let own: [u8; 32] = hex::decode(ch["receiver_device_pub"].as_str().unwrap()).unwrap().try_into().unwrap();
        let msg = crate::recv::identity::link_possession_message(&nonce, fps.0, fps.1, cert, &own);
        json!({"type": "identity-expose", "v": 2, "binding_type": 3, "nonce": ch["nonce"].clone(),
               "cert": d["cert"].clone(), "possession_sig": hex::encode(kp.sign(&msg).as_ref())})
    }

    #[test]
    fn only_a_link_that_proved_the_recorded_key_is_sent_to() {
        let (d, kp, host) = vector();
        let fps = (d["fp_daemon"].as_str().unwrap(), d["fp_browser"].as_str().unwrap());
        let mut gate = KeyGate::for_record(&host, "browser").expect("a provesKey record is gated");
        assert!(!gate.proven_on("l1", Some(fps)), "nothing is proven before a challenge");
        assert!(gate.challenge("l1", None).is_none(), "no challenge while the fingerprints are unknown");
        let ch = gate.challenge("l1", Some(fps)).expect("one challenge per link and fingerprints");
        assert!(gate.challenge("l1", Some((fps.1, fps.0))).is_none());
        // The pair-secret holder without the key: it can only say it has none.
        let none = json!({"type": "identity-unavailable", "nonce": ch["nonce"].clone()});
        assert!(matches!(gate.answer("l1", &none, Some(fps)), KeyAnswer::Refused(_)));
        assert!(!gate.proven_on("l1", Some(fps)));
        // Another key, properly bound: refused.
        let other = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let mut other_cert = host.cert.clone();
        other_cert.device_pub = other.public_key().as_ref().try_into().unwrap();
        other_cert.user_pub = other_cert.device_pub;
        let mut canon = b"filament/identity-device-cert/v1".to_vec();
        canon.extend_from_slice(&other_cert.device_pub);
        canon.extend_from_slice(&other_cert.user_pub);
        canon.extend_from_slice(&other_cert.expires.to_le_bytes());
        canon.extend_from_slice(&other_cert.issued.to_le_bytes());
        other_cert.sig = other.sign(&canon).as_ref().try_into().unwrap();
        let mut wrong = answer(&d, &other, &other_cert, &ch, fps);
        wrong["cert"] = other_cert.to_json();
        assert!(matches!(gate.answer("l1", &wrong, Some(fps)), KeyAnswer::Refused(_)));
        // The recorded key, signed for another link's fingerprints: refused.
        let elsewhere = answer(&d, &kp, &host.cert, &ch, ("SHA-256 AA:BB", fps.1));
        assert!(matches!(gate.answer("l1", &elsewhere, Some(fps)), KeyAnswer::Refused(_)));
        // A stale nonce, or fingerprints not known yet: not an answer at all.
        let mut stale = answer(&d, &kp, &host.cert, &ch, fps);
        stale["nonce"] = json!(hex::encode([1u8; 32]));
        assert_eq!(gate.answer("l1", &stale, Some(fps)), KeyAnswer::Ignored);
        let ok = answer(&d, &kp, &host.cert, &ch, (fps.1, fps.0));
        assert_eq!(gate.answer("l1", &ok, None), KeyAnswer::Ignored);
        // The recorded key, bound to this link: proven, on this link only.
        assert_eq!(gate.answer("l1", &ok, Some(fps)), KeyAnswer::Proven);
        assert!(gate.proven_on("l1", Some(fps)) && !gate.proven_on("l2", Some(fps)));
        // The same link id, its transport rebuilt with other fingerprints:
        // not proven, and challenged again before anything is offered.
        let rebuilt = (fps.0, "SHA-256 10:32:54:76:98:BA:DC:FE:00");
        assert!(!gate.proven_on("l1", Some(rebuilt)), "a proof holds only on the fingerprints it signed");
        let again = gate.challenge("l1", Some(rebuilt)).expect("the rebuilt transport is challenged again");
        assert_ne!(again["nonce"], ch["nonce"]);
        let reproof = answer(&d, &kp, &host.cert, &again, rebuilt);
        assert_eq!(gate.answer("l1", &reproof, Some(rebuilt)), KeyAnswer::Proven);
        assert!(gate.proven_on("l1", Some(rebuilt)));
    }

    #[test]
    fn a_record_that_does_not_prove_its_key_is_not_gated() {
        let (_, _, mut host) = vector();
        host.proves_key = false;
        assert!(KeyGate::for_record(&host, "browser").is_none());
    }
}

#[cfg(test)]
mod carrier_gate_tests {
    use super::may_carry;

    /// The field defect this gate closes: a roster entry carrying a device's
    /// channel hash made the sending side treat that link as the device and
    /// offer the file before the peer proved anything. Only the proven case
    /// (or a transport that authenticates by itself) may carry.
    #[test]
    fn a_channel_bound_link_carries_nothing_until_the_peer_proves() {
        // Revert arm: delete the gate and let the ChannelReady arm set active on
        // `proves` alone; this assertion then fails.
        assert!(!may_carry(false, false, false, false), "a channel match alone must carry nothing");
        assert!(may_carry(false, false, false, true), "a passed proof may carry");
        assert!(may_carry(false, true, false, false), "a direct link is born verified");
        assert!(may_carry(false, false, true, false), "a LAN link is authenticated by its reservation");
        assert!(may_carry(true, false, false, false), "a code ceremony authenticates the session");
    }
}

#[cfg(test)]
mod incident_sequence_tests {
    use super::{peer_proof_ok, proof_for};

    /// The 2026-12-07 sequence: a signalling session carries the device's
    /// channel hash, so the sending side believes it is the device. It must not
    /// become the target, and a proof it invents must not pass; only the real
    /// device's proof, made over this link's fingerprints, may.
    #[test]
    fn a_session_that_carries_the_channel_but_not_the_secret_cannot_activate() {
        let (secret, my_uid, peer_uid) = ("device-pair-secret", "uid-me", "uid-them");
        let (my_fp, their_fp) = ("FP-AAAA", "FP-BBBB");

        // The real device's proof, over this link.
        let real = proof_for(secret, peer_uid, peer_uid, my_uid, my_fp, their_fp);
        assert!(peer_proof_ok(secret, peer_uid, my_uid, my_fp, their_fp, &real));

        // An impostor that does not hold the secret cannot produce it.
        let forged = proof_for("some-other-secret", peer_uid, peer_uid, my_uid, my_fp, their_fp);
        assert!(!peer_proof_ok(secret, peer_uid, my_uid, my_fp, their_fp, &forged));

        // A proof replayed from another link (different fingerprints) fails, so
        // a recording of the real device's proof is useless here.
        let elsewhere = proof_for(secret, peer_uid, peer_uid, my_uid, "FP-CCCC", "FP-DDDD");
        assert!(!peer_proof_ok(secret, peer_uid, my_uid, my_fp, their_fp, &elsewhere));

        // A proof made for a different pairing (different prover uid) fails too.
        let other_uid = proof_for(secret, "uid-someone-else", "uid-someone-else", my_uid, my_fp, their_fp);
        assert!(!peer_proof_ok(secret, peer_uid, my_uid, my_fp, their_fp, &other_uid));
    }
}
