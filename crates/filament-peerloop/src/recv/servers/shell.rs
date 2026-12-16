//! PTY-open orchestration: admission, reattach-vs-spawn, mux registration,
//! ack/replay ordering and session identity. Process spawn, PTY IO, user-drop
//! argv resolution, the process-wide PTY cap and the session map are host
//! effects behind [`PtyBackend`]; this module owns every protocol/state
//! decision.
//!
//! `pty-server` is default-on. A build without it keeps the frame vocabulary
//! and the shared admission code, compiles no PTY backend, and answers a
//! well-formed open with a NAMED `l2-close` instead of silence, exactly like
//! the reduced sync and exec receivers.

use crate::conn::Conn;
use crate::l2::{self, Mux};
use crate::recv::dispatch::ParkedOpen;
#[cfg(feature = "pty-server")]
use crate::recv::dispatch::{park_on_deny, ParkKind};
use crate::recv::ports::RecvPorts;
#[cfg(feature = "pty-server")]
use crate::shell::ShellHost;
use async_trait::async_trait;
use filament_transport::net::Transport;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;

/// The named refusal a build without `pty-server` sends.
pub const PTY_SERVER_UNAVAILABLE: &str = "pty receive is not available in this build";

/// The honest close for a reduced build that admitted the frame vocabulary but
/// has no PTY state machine. Testable without a Conn.
pub fn pty_unavailable_close(v: &Value) -> Option<(u32, Value)> {
    let sid = l2::wire_sid(v)?;
    // Parity with the mount/sync/exec reduced refusals: only a valid L2-half
    // sid names a stream this build could have opened. A low-half or wrapped
    // value is not a PTY stream and must not be echoed into an `l2-close`.
    if !l2::is_l2_sid(sid) {
        return None;
    }
    Some((
        sid,
        json!({
            "type": "l2-close",
            "sid": sid,
            "err": PTY_SERVER_UNAVAILABLE,
        }),
    ))
}

/// Admission-free named refusal for a build with `pty-server` off.
///
/// The reduced open runs BEFORE admission: it has no serving gate or session
/// store, so it answers only a syntactically valid L2-half sid. Every
/// serving-off/denial rule stays in the full state machine's `admit_pty_open`.
pub async fn open_pty_unavailable(conn: &Conn, pid: &str, v: &Value) {
    if let (Some((_, close)), Some(t)) = (pty_unavailable_close(v), conn.transport_of(pid)) {
        let _ = t.send_control(&close).await;
    }
}

/// What an open does once admission has passed and the session store answered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PtyAction {
    Reattach,
    Spawn,
    /// A resume-only open whose session is gone: close with NO_SUCH_SESSION.
    CloseNoSession,
}

pub fn pty_open_action(live_session: bool, resume: bool) -> PtyAction {
    if live_session {
        PtyAction::Reattach
    } else if resume {
        PtyAction::CloseNoSession
    } else {
        PtyAction::Spawn
    }
}

/// A live PTY session. The host owns the child and IO; the library owns the
/// session identity and which link/sid it is attached to.
pub trait PtySession: Send + Sync {
    /// Downcast seam for the host's pump task (the library never inspects it).
    ///
    /// REQUIRED, deliberately: a host that cannot name its own session type
    /// must fail to compile here rather than default to `&()` and silently
    /// start no pumps after the ack, which hangs the initiator.
    fn as_any(&self) -> &dyn std::any::Any;
    fn attach(&self, t: Arc<dyn Transport>, sid: u32, resume_from: Option<u64>);
    fn resize(&self, cols: u16, rows: u16);
    fn detach(&self);
    fn end(&self);
    /// Install the teardown for the CURRENT attachment. The host runs it when
    /// the session ends on its own (natural shell exit, lifetime/idle reap,
    /// revocation, or the store being dropped), which is a path that never
    /// comes back through the receive loop: without this the mux kept the
    /// dead session's stream and resizer registered until the link died.
    ///
    /// Replacing the slot is intentional: an attachment is superseded by a
    /// newer one, and only the newest sid may be released. Returns `false`
    /// when the session already ended, so the caller releases its stream
    /// immediately instead of leaving it registered forever.
    fn set_end_cleanup(&self, _cleanup: Box<dyn FnOnce() + Send>) -> bool {
        // A host that cannot notify us on session end must NOT claim it will:
        // returning true here would drop the release and leak the stream. The
        // caller treats false as "release it now".
        false
    }
}

/// Everything the host needs to create one PTY session.
pub struct PtySpawnSpec {
    pub terminal_scope: Option<crate::shell_gate::TerminalSessionScope>,
    pub session_id: String,
    pub transport: Arc<dyn Transport>,
    pub sid: u32,
    pub cols: u16,
    pub rows: u16,
    pub term: String,
    pub argv: Vec<String>,
    pub device_pub: Option<[u8; 32]>,
    /// The receive loop's access-store cut set, re-read by the live session
    /// on every recheck: a device frozen or removed there loses its shell,
    /// attached or detached. `None` where no store applies (an agreement
    /// session has its own lifetime).
    pub access_cut: Option<crate::access_store::SharedAccessStore>,
}

#[async_trait]
pub trait PtyBackend: Send + Sync {
    async fn get_live(&self, session_id: &str) -> Option<Arc<dyn PtySession>>;
    /// Reserve the process-wide PTY slot. The opaque token is handed to
    /// `spawn`, so the cap cannot be lost between check and creation.
    fn reserve(&self) -> Option<Box<dyn std::any::Any + Send>>;
    /// Spawn with the reserved slot; `None` means the backend already sent the
    /// precise `l2-close{err}`.
    async fn spawn(
        &self,
        spec: PtySpawnSpec,
        reservation: Box<dyn std::any::Any + Send>,
    ) -> Option<Arc<dyn PtySession>>;
    /// Drop the host's record of a session that has just been ended.
    ///
    /// REQUIRED, deliberately: `end()` is asynchronous, so a `pty-close`
    /// followed by a re-open with the same stable id must not find the dying
    /// handle and take the reattach path. The host's session map is the only
    /// place that can answer "is this id still live", so it is the only place
    /// that can forget it.
    async fn forget(&self, session_id: &str);
    /// Pump inbound stream bytes and resize events into the session.
    fn start_pumps(
        &self,
        session: Arc<dyn PtySession>,
        input: mpsc::Receiver<PipeItem>,
        resize: mpsc::UnboundedReceiver<(u16, u16)>,
    );
    /// Resolve the shell argv. Whether the user drop can actually run is a
    /// separate admission fact: [`PtyBackend::user_drop_available`].
    fn shell_argv(&self, shell_user: &Option<String>) -> Vec<String>;
    /// The host's user-drop explanation is empty when the drop can run.
    fn user_drop_available(&self, shell_user: &Option<String>) -> bool;
    /// Bound the DETACHED sessions of `session_id`'s device scope
    /// ([`l2::pty_session_scope`]) before a fresh spawn for it, ending the
    /// oldest detached ones first. [`Eviction::PerPeerCap`] ends them until
    /// fewer than [`l2::MAX_DETACHED_PER_PEER`] remain; [`Eviction::ForSlot`]
    /// ends the single oldest one because the process-wide cap is full.
    /// Returns how many ended, and returns only once their PTY slots are free,
    /// so a reservation right after it can succeed.
    ///
    /// REQUIRED, deliberately: a host that keeps no detached sessions answers
    /// 0, but one that does must not silently skip the bound (#927: closed
    /// terminals piled up until the peer was refused). It never ends an
    /// attached session, nor any session of another scope.
    async fn evict_detached(&self, session_id: &str, why: Eviction) -> usize;
    /// End every session of `device`, attached or detached, and forget them:
    /// its access was cut (frozen or removed in the access store) or ended.
    /// Returns how many. REQUIRED for the same reason as `evict_detached`: a
    /// cut must not leave the device's shells running until the idle reaper.
    async fn end_device(&self, device: &[u8; 32]) -> usize;
}

/// Why [`PtyBackend::evict_detached`] is asked to end detached sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eviction {
    /// Keep this scope under [`l2::MAX_DETACHED_PER_PEER`] detached sessions.
    PerPeerCap,
    /// The process-wide PTY cap is full: give up this scope's oldest detached
    /// session, if it has one.
    ForSlot,
}

pub type PipeItem = l2::PipeItem;

/// A host that compiles no PTY backend (a reduced profile, or a Core host that
/// does not serve terminals). Every lookup, reservation and spawn answers
/// "none"; a build with `pty-server` on that installs this value refuses an
/// open at the reservation instead of pretending it can serve one.
pub struct UnavailablePty;

#[async_trait]
impl PtyBackend for UnavailablePty {
    async fn get_live(&self, _session_id: &str) -> Option<Arc<dyn PtySession>> {
        None
    }
    fn reserve(&self) -> Option<Box<dyn std::any::Any + Send>> {
        None
    }
    async fn spawn(
        &self,
        _spec: PtySpawnSpec,
        _reservation: Box<dyn std::any::Any + Send>,
    ) -> Option<Arc<dyn PtySession>> {
        None
    }
    async fn forget(&self, _session_id: &str) {}
    fn start_pumps(
        &self,
        _session: Arc<dyn PtySession>,
        _input: mpsc::Receiver<PipeItem>,
        _resize: mpsc::UnboundedReceiver<(u16, u16)>,
    ) {
    }
    fn shell_argv(&self, _shell_user: &Option<String>) -> Vec<String> {
        Vec::new()
    }
    fn user_drop_available(&self, _shell_user: &Option<String>) -> bool {
        false
    }
    async fn evict_detached(&self, _session_id: &str, _why: Eviction) -> usize {
        0
    }
    async fn end_device(&self, _device: &[u8; 32]) -> usize {
        0
    }
}

/// Install the host-side release for one attachment. The session task calls it
/// on every exit path that does not come back through the receive loop
/// (natural shell exit, reaper, revocation, store removal). The generation
/// check makes a late exit harmless if the sid has since been reused.
pub async fn install_end_cleanup(mux: &Arc<Mux>, sid: u32, sess: &Arc<dyn PtySession>) {
    let Some(generation) = mux.stream_generation(sid).await else {
        return;
    };
    let cleanup_mux = mux.clone();
    let cleanup = Box::new(move || {
        tokio::spawn(async move {
            cleanup_mux.drop_stream_if(sid, generation).await;
        });
    });
    if !sess.set_end_cleanup(cleanup) {
        // The session ended between the open and this registration. The host
        // cannot notify us, so release the stream here.
        mux.drop_stream_if(sid, generation).await;
    }
}

/// Why a fresh PTY attachment could not be created. `attach_pty` has already
/// sent the precise close (or the backend did); the caller only decides what to
/// log.
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum PtyAttachError {
    Capacity,
    Collision,
    Refused(String),
    BackendRefused,
}

/// Create ONE fresh PTY attachment on an already-admitted mux/stream id.
///
/// This is the shared host seam for the standing `pty-open` endpoint and the
/// agreement-scoped PTY endpoint: reservation, collision-safe stream identity,
/// resize registration, the ack, the host spawn, pumps and natural-end cleanup
/// are written once. It performs NO authorization decision; the caller must
/// have admitted the open. `before_spawn` is the caller's last identity check
/// (the agreement path revalidates its standard nonroot account there).
///
/// Returns the live session, or `None` after sending the precise close itself
/// (capability/collision/revalidation refusal or a backend spawn refusal).
pub async fn attach_pty(
    mux: &Arc<Mux>,
    transport: Arc<dyn Transport>,
    sid: u32,
    session_id: String,
    cols: u16,
    rows: u16,
    term: String,
    argv: Vec<String>,
    device_pub: Option<[u8; 32]>,
    terminal_scope: Option<crate::shell_gate::TerminalSessionScope>,
    access_cut: Option<crate::access_store::SharedAccessStore>,
    backend: &dyn PtyBackend,
    before_spawn: impl FnOnce() -> Result<(), String>,
) -> Result<Arc<dyn PtySession>, PtyAttachError> {
    // #927: detached sessions are bounded per peer BEFORE the reservation, so
    // shells whose terminals went away without a goodbye cannot pile up until
    // this peer (or every peer) is refused. Only this device scope's own
    // detached sessions are candidates; an attached shell is never ended.
    backend.evict_detached(&session_id, Eviction::PerPeerCap).await;
    // The cap is the host's: `reserve` returns the one slot it enforces, and
    // the same figure is named in the refusal, so it cannot drift. A full cap
    // first takes back this peer's own oldest detached shell, if it has one,
    // rather than refusing a terminal the user is looking at.
    let reservation = match backend.reserve() {
        Some(r) => Some(r),
        None if backend.evict_detached(&session_id, Eviction::ForSlot).await > 0 => {
            backend.reserve()
        }
        None => None,
    };
    let Some(reservation) = reservation else {
        let _ = transport
            .send_control(&json!({
                "type": "l2-close", "sid": sid, "err": l2::pty_capacity_reason(),
            }))
            .await;
        return Err(PtyAttachError::Capacity);
    };
    let Some(rx) = mux
        .register_pty_stream(sid, session_id.clone())
        .await
    else {
        let _ = transport
            .send_control(&json!({
                "type": "l2-close", "sid": sid, "err": "sid in use",
            }))
            .await;
        return Err(PtyAttachError::Collision);
    };
    let (rtx, rrx) = mpsc::unbounded_channel::<(u16, u16)>();
    mux.register_resizer(sid, rtx).await;
    // Revalidate immediately before the host spawn. On failure, release the
    // reserved slot, the stream and the resizer and name the refusal.
    if let Err(reason) = before_spawn() {
        mux.drop_pty(sid).await;
        let _ = transport
            .send_control(&json!({
                "type": "l2-close", "sid": sid, "err": reason,
            }))
            .await;
        return Err(PtyAttachError::Refused(reason));
    }
    let _ = transport
        .send_control(&json!({ "type": "pty-open-ack", "sid": sid }))
        .await;
    let spec = PtySpawnSpec {
        terminal_scope,
        session_id,
        transport,
        sid,
        cols,
        rows,
        term,
        argv,
        device_pub,
        access_cut,
    };
    match backend.spawn(spec, reservation).await {
        Some(sess) => {
            backend.start_pumps(sess.clone(), rx, rrx);
            install_end_cleanup(mux, sid, &sess).await;
            Ok(sess)
        }
        None => {
            mux.drop_pty(sid).await;
            Err(PtyAttachError::BackendRefused)
        }
    }
}


/// Remove every binding whose EXACT admitted key is `session_id`, and close the
/// stream/resizer each one owned. The key is device-scoped by admission, so
/// this can only supersede the same device's own attachment; a different
/// device presenting the same raw client id has a different key.
///
/// Bindings are removed BEFORE their streams are closed so a concurrent
/// link-close/detach path can no longer find an old attachment and enqueue a
/// `detach` behind the new `attach` (which would detach the current
/// generation).
#[cfg(feature = "pty-server")]
async fn prune_session_attachments(
    session_id: &str,
    keep: Option<(&str, u32)>,
    muxes: &HashMap<String, Arc<Mux>>,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
) {
    let mut stale: Vec<(String, u32)> = Vec::new();
    for (binding_pid, sid_map) in bindings.iter_mut() {
        sid_map.retain(|old_sid, key| {
            let kept = keep.is_some_and(|(keep_pid, keep_sid)| {
                keep_pid == binding_pid.as_str() && keep_sid == *old_sid
            });
            if key == session_id && !kept {
                stale.push((binding_pid.clone(), *old_sid));
                false
            } else {
                true
            }
        });
    }
    bindings.retain(|_, sid_map| !sid_map.is_empty());
    for (binding_pid, old_sid) in stale {
        if let Some(old_mux) = muxes.get(&binding_pid) {
            // Only the stream this exact key still owns. A stale binding must
            // not become a handle for dropping a forward/mount/other PTY that
            // has since reused the sid.
            if old_mux.stream_owner(old_sid).await.as_deref() == Some(session_id) {
                old_mux.drop_stream(old_sid).await;
            }
        }
    }
}

/// Drop bindings on `pid` whose sid no longer names a stream owned by that
/// exact session key. Natural session exit releases the stream through the end
/// callback (which cannot reach the receive-loop-owned map), so the entry can
/// briefly outlive it; validating here keeps a stale key from refusing another
/// session that legitimately reuses the sid, or from authorizing a close.
async fn prune_stale_link_bindings(
    pid: &str,
    mux: &Arc<Mux>,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
) {
    let entries: Vec<(u32, String)> = bindings
        .get(pid)
        .map(|sid_map| {
            sid_map
                .iter()
                .map(|(sid, key)| (*sid, key.clone()))
                .collect()
        })
        .unwrap_or_default();
    let mut stale = Vec::new();
    for (sid, key) in entries {
        if mux.stream_owner(sid).await.as_deref() != Some(key.as_str()) {
            stale.push(sid);
        }
    }
    if stale.is_empty() {
        return;
    }
    if let Some(sid_map) = bindings.get_mut(pid) {
        for sid in stale {
            sid_map.remove(&sid);
        }
    }
    bindings.retain(|_, sid_map| !sid_map.is_empty());
}

#[cfg(feature = "pty-server")]
#[allow(clippy::too_many_arguments)]
pub async fn open_pty(
    ports: &RecvPorts,
    conn: &mut Conn,
    pid: String,
    v: &Value,
    shell_user: &Option<String>,
    muxes: &mut HashMap<String, Arc<Mux>>,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
    l2_enabled: bool,
    parked: &mut Vec<ParkedOpen>,
) {
    let backend = ports.pty.as_ref();
    let admission = crate::shell::admit::admit_pty_open(
        conn,
        &pid,
        v,
        &crate::shell::admit::ShellAdmissionConfig { serving: l2_enabled },
        shell_user,
        |eff| backend.user_drop_available(eff),
    )
    .await;
    let (login, t, sid, dev, device_pub, plan) = match admission {
        crate::shell::admit::ShellAdmission::Admitted {
            login,
            transport,
            sid,
            device,
            device_pub,
            plan,
        } => (login, transport, sid, device, device_pub, plan),
        crate::shell::admit::ShellAdmission::Ignored => return,
        crate::shell::admit::ShellAdmission::Denied(d) => {
            let known = |p: &[u8; 32]| ports.store.devices_find_by_device_pub(p).is_some();
            let revoked = |p: &[u8; 32]| ports.identity.device_cert_revoked(p);
            let delegated = |p: &[u8; 32]| {
                conn.host
                    .delegated_access_for(p)
                    .is_some_and(|a| a.expired(filament_id::now_secs()))
            };
            if park_on_deny(
                &known,
                &revoked,
                &delegated,
                ports.identity.gate_settle_ms(),
                parked,
                conn,
                &pid,
                ParkKind::Pty,
                &d.transport,
                d.sid,
                v,
                &d.reason,
                d.engine,
            )
            .await
            {
                return;
            }
            let who = d.device.as_deref().unwrap_or("<unverified>");
            conn.log
                .say(&format!("l2: pty refused: {who}: {}", d.reason));
            // Filed only when this open asks; otherwise the newest is reported.
            let mut d = d;
            crate::shell::off::attach_request(conn.host.as_ref(), &mut d.refusal, d.device_pub, Some(v), "shell");
            let refusal = ports
                .identity
                .reinvite_refusal(d.refusal, d.device_pub.as_ref());
            let _ = d.transport.send_control(&refusal.close_frame(d.sid)).await;
            return;
        }
    };
    let session_id = plan.session;
    let term = plan.term;
    let pty_cmd = plan.cmd;
    let resume = plan.resume;
    let cols = plan.cols;
    let rows = plan.rows;
    let mux = muxes
        .entry(pid.clone())
        .or_insert_with(|| l2::Mux::new(t.clone(), conn.host.clone()))
        .clone();
    let live_session = backend.get_live(&session_id).await;
    let action = pty_open_action(live_session.is_some(), resume);
    if action == PtyAction::CloseNoSession {
        let _ = t
            .send_control(&json!({
                "type": "l2-close",
                "sid": sid,
                "err": crate::l2::NO_SUCH_SESSION,
            }))
            .await;
        return;
    }

    // A natural session exit releases its stream but cannot reach this map.
    // Validate first so a stale entry neither refuses a legitimate new owner of
    // the sid nor authorizes ending/dropping a stream it does not own.
    prune_stale_link_bindings(&pid, &mux, bindings).await;

    // OWNERSHIP BEFORE ANY DESTRUCTIVE CLEANUP. A sid already bound to another
    // exact session key, or a live stream this link carries without a PTY
    // binding for OUR key, belongs to someone else: refuse and leave it whole.
    let incoming_owner = bindings
        .get(&pid)
        .and_then(|sid_map| sid_map.get(&sid))
        .cloned();
    let has_stream = mux.has_stream(sid).await;
    let live_owner = if has_stream {
        mux.stream_owner(sid).await
    } else {
        None
    };
    let duplicate =
        live_session.is_some() && has_stream && live_owner.as_deref() == Some(session_id.as_str());
    let foreign_binding = incoming_owner
        .as_deref()
        .is_some_and(|owner| owner != session_id);
    // A live stream is ours only when it was registered as a PTY stream with
    // EXACTLY our key. A non-PTY stream (owner None) or another PTY's stream is
    // never displaced, even if a stale binding claims this sid.
    let foreign_stream =
        has_stream && live_owner.as_deref() != Some(session_id.as_str());
    if foreign_binding || foreign_stream {
        conn.log
            .say(&format!("l2: pty refused: sid {sid:#x} in use"));
        let _ = t
            .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "sid in use" }))
            .await;
        return;
    }
    // MONOTONIC PTY SIDS: a new attachment may only use a sid ABOVE every PTY
    // sid this link has registered. Duplicate opens of the live sid are
    // idempotent and decided above; a retired/lower sid is refused by name.
    if !duplicate && mux.pty_sid_retired(sid) {
        conn.log
            .say(&format!("l2: pty refused: sid {sid:#x} is retired"));
        let _ = t
            .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "sid retired" }))
            .await;
        return;
    }

    // CAP WITH REPLACEMENT ACCOUNTED FOR. Only streams this exact session owns
    // on THIS link are about to be freed; unrelated streams are never counted
    // as reclaimable. Refuse before pruning when even freeing our own slot
    // cannot make room, so a possible replacement does not lose the healthy
    // old attachment for nothing.
    let live = mux.live_streams().await;
    let mut own_live = 0usize;
    if let Some(sid_map) = bindings.get(&pid) {
        for (old_sid, key) in sid_map {
            if key == &session_id
                && mux.stream_owner(*old_sid).await.as_deref() == Some(session_id.as_str())
            {
                own_live += 1;
            }
        }
    }
    // A duplicate keeps its live stream; a fresh attachment adds one.
    let projected = if duplicate {
        live.saturating_sub(own_live)
    } else {
        live.saturating_sub(own_live) + 1
    };
    if projected > l2::MAX_STREAMS_PER_LINK {
        let what = if action == PtyAction::Reattach {
            "reattach"
        } else {
            "open"
        };
        conn.log
            .say(&format!("l2: pty {what} refused: too many streams on this link"));
        let _ = t
            .send_control(&json!({
                "type": "l2-close", "sid": sid, "err": l2::pty_link_full_reason(),
            }))
            .await;
        return;
    }

    // Supersede this session's previous attachment(s), on this link or another
    // one. Removal closes the old mux pipe and resizer, so its input/resize
    // pumps exit instead of accumulating one per reconnect. A duplicate keeps
    // the currently live (pid, sid) attachment.
    let keep = duplicate.then_some((pid.as_str(), sid));
    prune_session_attachments(&session_id, keep, muxes, bindings).await;

    if duplicate {
        let Some(sess) = live_session else { return };
        let _ = t
            .send_control(&json!({ "type": "pty-open-ack", "sid": sid }))
            .await;
        sess.attach(t.clone(), sid, plan.resume_from);
        sess.resize(cols, rows);
        bindings
            .entry(pid.clone())
            .or_default()
            .insert(sid, session_id.clone());
        install_end_cleanup(&mux, sid, &sess).await;
        conn.log.say(&format!(
            "l2: pty REATTACHED to '{}', {cols}x{rows}",
            dev.or_else(|| device_pub.map(|k| crate::device_ref::DeviceRef::for_key(&k, None).key_name)).unwrap_or_default()
        ));
        return;
    }

    if action == PtyAction::Reattach {
        let Some(sess) = live_session else { return };
        let Some(rx) = mux.register_pty_stream(sid, session_id.clone()).await else {
            conn.log
                .say(&format!("l2: pty reattach refused: sid {sid:#x} in use"));
            let _ = t
                .send_control(&json!({ "type": "l2-close", "sid": sid, "err": "sid in use" }))
                .await;
            return;
        };
        let (rtx, rrx) = mpsc::unbounded_channel::<(u16, u16)>();
        mux.register_resizer(sid, rtx).await;
        let _ = t
            .send_control(&json!({ "type": "pty-open-ack", "sid": sid }))
            .await;
        sess.attach(t.clone(), sid, plan.resume_from);
        sess.resize(cols, rows);
        bindings
            .entry(pid.clone())
            .or_default()
            .insert(sid, session_id.clone());
        backend.start_pumps(sess.clone(), rx, rrx);
        install_end_cleanup(&mux, sid, &sess).await;
        conn.log.say(&format!(
            "l2: pty REATTACHED to '{}', {cols}x{rows}",
            dev.or_else(|| device_pub.map(|k| crate::device_ref::DeviceRef::for_key(&k, None).key_name)).unwrap_or_default()
        ));
        return;
    }
    // The argv is resolved by the host's shell policy (its shell program and
    // user-drop decision), then the ONE shared attachment seam acks, reserves
    // and spawns. The library keeps the framing and session identity.
    let shell_argv = backend.shell_argv(&login.drop_to());
    let shell_host = ShellHost::new(&shell_argv);
    let argv = if pty_cmd.is_empty() {
        shell_host.interactive_args()
    } else {
        shell_host.exec_cmd_args(&pty_cmd)
    };
    let terminal_scope = crate::shell_gate::TerminalSessionScope::capture(conn, &pid);
    let _sess = match attach_pty(
        &mux, t.clone(), sid, session_id.clone(), cols, rows, term, argv,
        device_pub, Some(terminal_scope),
        Some(conn.access_cache().clone()), backend, || Ok(()),
    )
    .await
    {
        Ok(sess) => sess,
        Err(PtyAttachError::Capacity) => {
            conn.log.say(&format!(
                "l2: pty refused: too many PTYs (global cap {})",
                l2::MAX_PTYS_GLOBAL
            ));
            return;
        }
        Err(PtyAttachError::Collision) => {
            conn.log
                .say(&format!("l2: pty refused: sid {sid:#x} in use"));
            return;
        }
        Err(PtyAttachError::Refused(reason)) => {
            conn.log.say(&format!("l2: pty refused: {reason}"));
            return;
        }
        Err(PtyAttachError::BackendRefused) => return,
    };
    bindings
        .entry(pid.clone())
        .or_default()
        .insert(sid, session_id.clone());
    conn.log.say(&format!(
        "l2: pty granted to '{}', {cols}x{rows}",
        dev.or_else(|| device_pub.map(|k| crate::device_ref::DeviceRef::for_key(&k, None).key_name)).unwrap_or_default()
    ));
}

/// A build with `pty-server` off compiles no orchestration and no backend. The
/// frame is answered by name instead of silence, so the initiator fails fast
/// with a reason rather than waiting out its open deadline.
#[cfg(not(feature = "pty-server"))]
#[allow(clippy::too_many_arguments)]
pub async fn open_pty(
    _ports: &RecvPorts,
    conn: &mut Conn,
    pid: String,
    v: &Value,
    _shell_user: &Option<String>,
    _muxes: &mut HashMap<String, Arc<Mux>>,
    _bindings: &mut HashMap<String, HashMap<u32, String>>,
    _l2_enabled: bool,
    _parked: &mut Vec<ParkedOpen>,
) {
    open_pty_unavailable(conn, &pid, v).await;
}

pub async fn retire_link(
    ports: &RecvPorts,
    pid: &str,
    muxes: &mut HashMap<String, Arc<Mux>>,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
) {
    if let Some(mux) = muxes.remove(pid) {
        mux.shutdown_all().await;
    }
    if let Some(sid_map) = bindings.remove(pid) {
        for session_id in sid_map.values() {
            if let Some(sess) = ports.pty.get_live(session_id).await {
                sess.detach();
            }
        }
    }
}

pub async fn pty_resize(
    ports: &RecvPorts,
    pid: &str,
    v: &Value,
    muxes: &mut HashMap<String, Arc<Mux>>,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
) {
    let Some(sid) = l2::wire_sid(v) else { return };
    let cols = v["cols"].as_u64().unwrap_or(80) as u16;
    let rows = v["rows"].as_u64().unwrap_or(24) as u16;
    if let Some(mux) = muxes.get(pid) {
        prune_stale_link_bindings(pid, mux, bindings).await;
    }
    if let Some(sid_map) = bindings.get(pid) {
        if let Some(session_id) = sid_map.get(&sid) {
            if let Some(sess) = ports.pty.get_live(session_id).await {
                sess.resize(cols, rows);
            }
        }
    }
    if let Some(mux) = muxes.get(pid) {
        mux.resize_pty(sid, cols, rows).await;
    }
}

/// Does this link's stored session key name the client's raw id?
///
/// Admission stores `<device key hex>\u{1}<client id>`; the browser sends
/// only its raw client id. Both the raw form (a programmatic caller that holds
/// the scoped key) and the suffix after the one acceptor-inserted separator
/// match.
fn scoped_session_matches(stored: &str, raw: &str) -> bool {
    stored == raw
        || stored
            .split_once('\u{1}')
            .is_some_and(|(_, client_id)| client_id == raw)
}

pub async fn pty_close(
    ports: &RecvPorts,
    pid: &str,
    v: &Value,
    muxes: &HashMap<String, Arc<Mux>>,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
) {
    let Some(raw) = v["session"].as_str().filter(|s| !s.is_empty()) else {
        return;
    };
    // Drop bindings whose stream has already ended before resolving. The
    // receive-loop-owned map can outlive a natural exit, and a stale entry must
    // not authorize ending or dropping a stream its sid now points at.
    if let Some(mux) = muxes.get(pid) {
        prune_stale_link_bindings(pid, mux, bindings).await;
    }
    // Resolve ONLY inside the closing link's own bindings. The session store is
    // process-wide and keyed by the device-scoped id, so a frame-named key
    // would let any peer end/forget another device's shell. A key this link
    // never opened is not this link's to close.
    let Some(sid_map) = bindings.get(pid) else {
        return;
    };
    let matches: Vec<(u32, String)> = sid_map
        .iter()
        .filter(|(_, stored)| scoped_session_matches(stored, raw))
        .map(|(sid, stored)| (*sid, stored.clone()))
        .collect();
    if matches.is_empty() {
        return;
    }
    let mut ended: Vec<&str> = Vec::new();
    for (matched_sid, session_id) in &matches {
        // OWNERSHIP CHECK: the sid must still be the stream THIS exact session
        // opened. A stale binding over a reused/foreign stream is removed at
        // the end, but it may not end/forget the session or drop that stream.
        let owns = match muxes.get(pid) {
            Some(mux) => {
                mux.stream_owner(*matched_sid).await.as_deref() == Some(session_id.as_str())
            }
            None => false,
        };
        if !owns {
            continue;
        }
        // The close is the end of THIS link's attachment: release its stream
        // and resizer now instead of waiting for the initiator's l2-close
        // (which a closing tab may never send) or for the link to die.
        if let Some(mux) = muxes.get(pid) {
            mux.drop_stream(*matched_sid).await;
        }
        if ended.contains(&session_id.as_str()) {
            continue;
        }
        if let Some(sess) = ports.pty.get_live(session_id).await {
            sess.end();
        }
        // The end is asynchronous and the handle may still look live until the
        // session task observes it. Forget the id unconditionally so a re-open
        // with the same stable id SPAWNS a fresh shell instead of reattaching to
        // the one being torn down.
        ports.pty.forget(session_id).await;
        ended.push(session_id.as_str());
    }
    if let Some(sid_map) = bindings.get_mut(pid) {
        sid_map.retain(|sid, _| !matches.iter().any(|(matched, _)| matched == sid));
    }
    bindings.retain(|_, sid_map| !sid_map.is_empty());
}

/// #927: the initiator sent `l2-close` for a PTY stream on this link: that
/// attachment is over (a cold client after the shell ended, a browser tab's
/// close, the daemon's warm bridge whose local client went away). DETACH the
/// session, so the detached-idle reaper and the per-peer bound apply to it,
/// and drop the binding. Before this the session kept its binding to a sid
/// nobody read: it was never "detached", so the idle reaper never fired and
/// the shell lived on with its PTY slot until the 8 h lifetime cap.
///
/// Detach, not end: a bare stream close is not a hangup (`pty-close` is), and
/// a client that comes back reattaches. Only the binding THIS exact session
/// key still owns is acted on; a stale entry over a reused sid is only pruned.
/// Must run BEFORE the mux drops the stream, while its owner is readable.
pub async fn pty_stream_closed(
    ports: &RecvPorts,
    pid: &str,
    sid: u32,
    muxes: &HashMap<String, Arc<Mux>>,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
) {
    let Some(session_id) = bindings
        .get(pid)
        .and_then(|sid_map| sid_map.get(&sid))
        .cloned()
    else {
        return;
    };
    let owns = match muxes.get(pid) {
        Some(mux) => mux.stream_owner(sid).await.as_deref() == Some(session_id.as_str()),
        None => false,
    };
    if let Some(sid_map) = bindings.get_mut(pid) {
        sid_map.remove(&sid);
    }
    bindings.retain(|_, sid_map| !sid_map.is_empty());
    if !owns {
        return;
    }
    if let Some(sess) = ports.pty.get_live(&session_id).await {
        sess.detach();
    }
}

pub async fn detach_link_ptys(
    ports: &RecvPorts,
    pid: &str,
    bindings: &mut HashMap<String, HashMap<u32, String>>,
) {
    if let Some(sid_map) = bindings.remove(pid) {
        for session_id in sid_map.values() {
            if let Some(sess) = ports.pty.get_live(session_id).await {
                sess.detach();
            }
        }
    }
}

#[cfg(all(test, feature = "pty-server"))]
mod tests {
    use super::{
        install_end_cleanup, open_pty, pty_close, pty_open_action, PtyAction, PtyBackend,
        PtySession, PtySpawnSpec,
    };
    use crate::conn::{Conn, Link, Presence};
    use crate::host::{HostServices, NoHost, VecLog};
    use crate::l2;
    use crate::l2::{Mux, MuxMap, L2_SID_BASE, MAX_PTYS_GLOBAL, NO_SUCH_SESSION};
    use crate::recv::ports::{test_support, RecvEnv, RecvPorts};
    use crate::refusal::SHELL_OFF_REASON;
    use filament_cap::capability as cap;
    use filament_cap::capability::BindingStrength;
    use filament_transport::net::Transport;
    use serde_json::{json, Value};
    use std::any::Any;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const PID: &str = "pty-peer";
    const PID_B: &str = "pty-peer-b";
    const SID: u32 = L2_SID_BASE + 9;
    const DEVICE: [u8; 32] = [5; 32];
    /// Another device: the `phone-b` links authenticate as it.
    const DEVICE_B: [u8; 32] = [6; 32];
    /// The stable, device-scoped id the admission plan derives for `client-1`
    /// from the verified device name.
    /// Sessions are scoped by the authenticated key (hex), never by a name.
    const SESSION: &str = "0505050505050505050505050505050505050505050505050505050505050505\u{1}client-1";

    #[tokio::test]
    async fn reattach_wins_over_resume_and_resume_without_a_session_closes() {
        assert_eq!(pty_open_action(true, false), PtyAction::Reattach);
        assert_eq!(pty_open_action(true, true), PtyAction::Reattach);
        assert_eq!(pty_open_action(false, true), PtyAction::CloseNoSession);
        assert_eq!(pty_open_action(false, false), PtyAction::Spawn);
    }

    #[derive(Default)]
    struct CaptureTransport {
        controls: Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl Transport for CaptureTransport {
        async fn send_control(&self, msg: &Value) -> anyhow::Result<()> {
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
        async fn flush(&self) -> anyhow::Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            64 * 1024
        }
        fn is_alive(&self) -> bool {
            true
        }
        fn is_dead(&self) -> bool {
            false
        }
        // This end answers, so the peer's opens (L2_SID_BASE | n) are in the peer's half.
        fn sid_answerer(&self) -> bool {
            true
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    /// A host whose access store grants `DEVICE` a shell here: these tests
    /// are about the order of the backend/mux effects, not the access rules
    /// (`access_gate` and `shell_gate` own those).
    struct AllowHost {
        mesh: crate::access_gate::test_store::TestMesh,
    }

    impl AllowHost {
        fn new() -> Self {
            let mesh = crate::access_gate::test_store::TestMesh::new([0x52; 32], &[DEVICE, DEVICE_B]);
            mesh.grant(DEVICE, tunlion_objects::Verb::Shell);
            mesh.grant(DEVICE_B, tunlion_objects::Verb::Shell);
            AllowHost { mesh }
        }
    }

    #[async_trait::async_trait]
    impl HostServices for AllowHost {
        // A decision needs trusted time; the inert default (0) refuses.
        fn now_secs(&self) -> u64 {
            crate::access_store::now_utc_secs()
        }
        fn settings_get_str(&self, key: &str) -> Option<String> {
            NoHost.settings_get_str(key)
        }
        fn devices_load(&self) -> Vec<(String, String)> {
            NoHost.devices_load()
        }
        fn is_self_uid(&self, a: &str, b: Option<&str>) -> bool {
            NoHost.is_self_uid(a, b)
        }
        fn rejoin_unwarned(&self) -> std::time::Duration {
            NoHost.rejoin_unwarned()
        }
        fn relay_banner(&self) -> String {
            NoHost.relay_banner()
        }
        fn relay_forbidden(&self) -> bool {
            NoHost.relay_forbidden()
        }
        fn channel_of(&self, secret: &str) -> String {
            NoHost.channel_of(secret)
        }
        fn roster_snapshot_json(&self) -> Option<String> {
            NoHost.roster_snapshot_json()
        }
        fn fleet_rv_present(&self) -> bool {
            false
        }
        fn config_dir(&self) -> std::path::PathBuf {
            self.mesh.dir.clone()
        }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> {
            Some(self.mesh.me)
        }
    }

    fn link(
        pid: &str,
        t: Arc<CaptureTransport>,
        verified_name: &str,
        host: Arc<dyn HostServices>,
    ) -> Link {
        Link {
            peer: None,
            info: json!({"id": pid}),
            name: "display name".into(),
            uid: None,
            transport: Some(t),
            workers: vec![],
            generation: 1,
            source: Default::default(),
            attempt: None,
            worker_sources: Default::default(),
            attempts: 0,
            trusted: true,
            expected_secret: None,
            lan_binding: None,
            verified_name: Some(verified_name.into()),
            presence: Presence::Ready,
            direct: true,
            direct_route: "direct-quic".into(),
            established_at: None,
            peer_daemon: false,
            identity_device_pub: Some(if verified_name == "phone-b" { DEVICE_B } else { DEVICE }),
            announced_device_pub: None,
            transport_id: crate::conn::next_transport_id(),
            pair_proof_answered_epoch: None,
            identity_user_pub: Some([3; 32]),
            identity_binding: BindingStrength::Proven,
            identity_state: cap::IdentityState::Resolved,
            identity_cert_expires: Some(1000),
            identity_proven_fps: None,
            principal_kind: cap::PrincipalKind::OwnerDevice,
            host,
        }
    }

    async fn connection(t: Arc<CaptureTransport>, log: Arc<VecLog>) -> Conn {
        let (sio, _far) = filament_signal::Client::loopback().await.unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let host: Arc<dyn HostServices> = Arc::new(AllowHost::new());
        let mut conn = Conn::for_command(
            filament_transport::TransportContext::default(),
            "http://127.0.0.1:9",
            sio,
            tx,
            "me".into(),
            false,
            None,
            false,
            false,
            log,
            host.clone(),
        );
        conn.links.insert(PID.into(), link(PID, t, "phone", host));
        conn
    }

    /// Every effect the library is allowed to cause on the host, counted.
    #[derive(Default)]
    struct Counters {
        lookups: AtomicUsize,
        reserves: AtomicUsize,
        spawns: AtomicUsize,
        forgets: AtomicUsize,
        attaches: AtomicUsize,
        detaches: AtomicUsize,
        ends: AtomicUsize,
        reserve_ok: AtomicBool,
        /// Whether the ack was already on the wire when `spawn` was called.
        acked_at_spawn: Mutex<Vec<bool>>,
        /// `(attachment sequence, bytes)` each input pump delivered. A pump from
        /// an older attachment must never appear after a takeover.
        inputs: Mutex<Vec<(u64, Vec<u8>)>>,
        /// Every eviction the library asked of the host, in order.
        evictions: Mutex<Vec<(String, super::Eviction)>>,
        /// The host holds one detached session of the opener's scope.
        detached_to_evict: AtomicBool,
    }

    struct FakeSession {
        c: Arc<Counters>,
        cleanup: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        ended: AtomicBool,
        attachment_seq: std::sync::atomic::AtomicU64,
    }

    impl FakeSession {
        fn new(c: Arc<Counters>) -> Arc<Self> {
            Arc::new(Self {
                c,
                cleanup: Mutex::new(None),
                ended: AtomicBool::new(false),
                attachment_seq: std::sync::atomic::AtomicU64::new(0),
            })
        }

        /// Simulate the session task ending on its own (shell exit / reaper).
        fn finish(&self) {
            self.ended.store(true, Ordering::SeqCst);
            let cleanup = self.cleanup.lock().unwrap().take();
            if let Some(cleanup) = cleanup {
                cleanup();
            }
        }
    }

    impl PtySession for FakeSession {
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn attach(&self, _t: Arc<dyn Transport>, _sid: u32, _resume_from: Option<u64>) {
            self.c.attaches.fetch_add(1, Ordering::SeqCst);
            self.attachment_seq.fetch_add(1, Ordering::SeqCst);
        }
        fn resize(&self, _cols: u16, _rows: u16) {}
        fn detach(&self) {
            self.c.detaches.fetch_add(1, Ordering::SeqCst);
        }
        fn end(&self) {
            // The real `end()` is asynchronous: the session task has not
            // necessarily marked the handle dead when the close returns. The
            // fake keeps it in the map until `forget`, which is exactly the
            // window the close->reopen regression lives in.
            self.c.ends.fetch_add(1, Ordering::SeqCst);
            self.finish();
        }
        fn set_end_cleanup(&self, cleanup: Box<dyn FnOnce() + Send>) -> bool {
            let mut slot = self.cleanup.lock().unwrap();
            if self.ended.load(Ordering::SeqCst) {
                return false;
            }
            *slot = Some(cleanup);
            true
        }
    }

    struct FakePty {
        c: Arc<Counters>,
        live: Arc<Mutex<HashMap<String, Arc<FakeSession>>>>,
    }

    #[async_trait::async_trait]
    impl PtyBackend for FakePty {
        async fn get_live(&self, session_id: &str) -> Option<Arc<dyn PtySession>> {
            self.c.lookups.fetch_add(1, Ordering::SeqCst);
            self.live
                .lock()
                .unwrap()
                .get(session_id)
                .map(|s| s.clone() as Arc<dyn PtySession>)
        }
        fn reserve(&self) -> Option<Box<dyn Any + Send>> {
            self.c.reserves.fetch_add(1, Ordering::SeqCst);
            self.c
                .reserve_ok
                .load(Ordering::SeqCst)
                .then(|| Box::new(()) as Box<dyn Any + Send>)
        }
        async fn spawn(
            &self,
            spec: PtySpawnSpec,
            _reservation: Box<dyn Any + Send>,
        ) -> Option<Arc<dyn PtySession>> {
            let acked = spec
                .transport
                .as_any()
                .downcast_ref::<CaptureTransport>()
                .map(|t| {
                    t.controls
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|v| v["type"] == "pty-open-ack")
                })
                .unwrap_or(false);
            self.c.acked_at_spawn.lock().unwrap().push(acked);
            self.c.spawns.fetch_add(1, Ordering::SeqCst);
            let sess = FakeSession::new(self.c.clone());
            self.live
                .lock()
                .unwrap()
                .insert(spec.session_id.clone(), sess.clone());
            Some(sess)
        }
        async fn forget(&self, session_id: &str) {
            self.c.forgets.fetch_add(1, Ordering::SeqCst);
            self.live.lock().unwrap().remove(session_id);
        }
        fn start_pumps(
            &self,
            session: Arc<dyn PtySession>,
            mut input: tokio::sync::mpsc::Receiver<crate::recv::servers::shell::PipeItem>,
            mut resize: tokio::sync::mpsc::UnboundedReceiver<(u16, u16)>,
        ) {
            let Some(fake) = session.as_any().downcast_ref::<FakeSession>() else {
                return;
            };
            let seq = fake.attachment_seq.load(Ordering::SeqCst);
            let c = self.c.clone();
            tokio::spawn(async move {
                while let Some(Some(bytes)) = input.recv().await {
                    c.inputs.lock().unwrap().push((seq, bytes.to_vec()));
                }
            });
            tokio::spawn(async move {
                while resize.recv().await.is_some() {}
            });
        }
        fn shell_argv(&self, _shell_user: &Option<String>) -> Vec<String> {
            vec!["/bin/sh".into()]
        }
        fn user_drop_available(&self, _shell_user: &Option<String>) -> bool {
            false
        }
        async fn evict_detached(&self, session_id: &str, why: super::Eviction) -> usize {
            self.c
                .evictions
                .lock()
                .unwrap()
                .push((session_id.to_string(), why));
            // A host holding one detached session of this scope gives it up
            // for the slot, which frees the reservation.
            if why == super::Eviction::ForSlot && self.c.detached_to_evict.swap(false, Ordering::SeqCst) {
                self.c.reserve_ok.store(true, Ordering::SeqCst);
                return 1;
            }
            0
        }
        async fn end_device(&self, _device: &[u8; 32]) -> usize {
            0
        }
    }

    struct Harness {
        conn: Conn,
        ports: RecvPorts,
        t: Arc<CaptureTransport>,
        log: Arc<VecLog>,
        muxes: MuxMap,
        bindings: HashMap<String, HashMap<u32, String>>,
        c: Arc<Counters>,
        live: Arc<Mutex<HashMap<String, Arc<FakeSession>>>>,
    }

    async fn harness(admitting: bool) -> Harness {
        let c = Arc::new(Counters::default());
        c.reserve_ok.store(admitting, Ordering::SeqCst);
        let live = Arc::new(Mutex::new(HashMap::new()));
        let backend = FakePty {
            c: c.clone(),
            live: live.clone(),
        };
        let t = Arc::new(CaptureTransport::default());
        let log = Arc::new(VecLog::new());
        let conn = connection(t.clone(), log.clone()).await;
        let ports = RecvPorts::new(
            Arc::new(test_support::NoIdentity),
            Arc::new(test_support::NoStore),
            Box::new(test_support::NoServers),
            Box::new(test_support::NoDaemon),
            Arc::new(test_support::NoPrompt),
            Box::new(backend),
            Arc::new(crate::present::NoScreen),
            RecvEnv::default(),
        );
        Harness {
            conn,
            ports,
            t,
            log,
            muxes: MuxMap::new(),
            bindings: HashMap::new(),
            c,
            live,
        }
    }

    fn open_frame_sid(session: &str, resume: bool, sid: u32) -> Value {
        json!({
            "type": "pty-open",
            "sid": sid,
            "session": session,
            "term": "xterm-256color",
            "cols": 80,
            "rows": 24,
            "resume": resume,
        })
    }

    fn open_frame(session: &str, resume: bool) -> Value {
        open_frame_sid(session, resume, SID)
    }

    async fn open_on(h: &mut Harness, pid: &str, frame: &Value) {
        open_pty(
            &h.ports,
            &mut h.conn,
            pid.into(),
            frame,
            &None,
            &mut h.muxes,
            &mut h.bindings,
            true,
            &mut Vec::new(),
        )
        .await;
    }

    async fn open(h: &mut Harness, frame: &Value) {
        open_on(h, PID, frame).await;
    }

    fn insert_live(h: &Harness, session_id: &str) -> Arc<FakeSession> {
        let sess = FakeSession::new(h.c.clone());
        h.live
            .lock()
            .unwrap()
            .insert(session_id.into(), sess.clone());
        sess
    }

    fn add_link(h: &mut Harness, pid: &str, verified_name: &str) {
        let host = h.conn.host.clone();
        h.conn.links.insert(
            pid.into(),
            link(
                pid,
                Arc::new(CaptureTransport::default()),
                verified_name,
                host,
            ),
        );
    }

    async fn pre_register(h: &mut Harness) -> tokio::sync::mpsc::Receiver<super::PipeItem> {
        pre_register_sid(h, SID).await
    }

    async fn pre_register_sid(
        h: &mut Harness,
        sid: u32,
    ) -> tokio::sync::mpsc::Receiver<super::PipeItem> {
        let mux = match h.muxes.get(PID) {
            Some(mux) => mux.clone(),
            None => {
                let mux = Mux::new(h.t.clone(), h.conn.host.clone());
                h.muxes.insert(PID.into(), mux.clone());
                mux
            }
        };
        mux.register_stream(sid).await.expect("sid is free")
    }

    fn controls(h: &Harness) -> Vec<Value> {
        h.t.controls.lock().unwrap().clone()
    }

    fn log_has(h: &Harness, needle: &str) -> bool {
        h.log.take().iter().any(|(_, line)| line.contains(needle))
    }

    #[tokio::test]
    async fn admission_precedes_every_backend_effect() {
        let mut h = harness(true).await;
        // Serving off: the admission endpoint answers shell-off and the handler
        // returns before it ever looks up a session, takes a cap slot or spawns.
        open_pty(
            &h.ports,
            &mut h.conn,
            PID.into(),
            &open_frame("client-1", false),
            &None,
            &mut h.muxes,
            &mut h.bindings,
            false,
            &mut Vec::new(),
        )
        .await;
        assert_eq!(
            controls(&h),
            vec![json!({
                "type": "l2-close",
                "sid": SID,
                "err": SHELL_OFF_REASON,
                "code": "shell-off",
                "as": "phone",
            })]
        );
        assert_eq!(h.c.lookups.load(Ordering::SeqCst), 0);
        assert_eq!(h.c.reserves.load(Ordering::SeqCst), 0);
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 0);
        assert!(h.muxes.is_empty());
    }

    #[tokio::test]
    async fn spawn_registers_the_stream_acks_and_only_then_spawns() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;

        assert_eq!(
            controls(&h),
            vec![json!({"type": "pty-open-ack", "sid": SID})],
            "the ack is the only control, and it precedes the spawn"
        );
        assert_eq!(h.c.lookups.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.reserves.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(
            h.c.acked_at_spawn.lock().unwrap().as_slice(),
            &[true],
            "the initiator is acked before the host is asked to spawn"
        );
        assert_eq!(
            h.muxes[PID].live_sids().await,
            vec![SID],
            "the stream is registered before the spawn"
        );
        assert_eq!(h.bindings[PID][&SID], SESSION);
    }

    #[tokio::test]
    async fn global_cap_refusal_uses_the_shared_cap_and_never_acks() {
        let mut h = harness(false).await;
        let _keep = pre_register_sid(&mut h, SID + 1).await;
        open(&mut h, &open_frame("client-1", false)).await;

        assert_eq!(h.c.reserves.load(Ordering::SeqCst), 1);
        assert_eq!(
            controls(&h),
            vec![json!({"type": "l2-close", "sid": SID, "err": l2::pty_capacity_reason()})]
        );
        assert_eq!(
            h.muxes[PID].live_sids().await,
            vec![SID + 1],
            "the refusal does not displace the unrelated stream"
        );
        assert!(
            log_has(&h, &format!("global cap {MAX_PTYS_GLOBAL}")),
            "the refusal names the one shared cap, not a second copy"
        );
        assert!(h.bindings.is_empty());
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 0);
    }

    /// #927: a fresh spawn first bounds this peer's DETACHED sessions, and a
    /// full process-wide cap takes back this peer's own oldest detached shell
    /// instead of refusing the terminal the user is opening.
    #[tokio::test]
    async fn a_full_cap_evicts_this_peers_detached_shell_instead_of_refusing() {
        let mut h = harness(false).await;
        h.c.detached_to_evict.store(true, Ordering::SeqCst);
        open(&mut h, &open_frame("client-1", false)).await;

        assert_eq!(
            h.c.evictions.lock().unwrap().as_slice(),
            &[
                (SESSION.to_string(), super::Eviction::PerPeerCap),
                (SESSION.to_string(), super::Eviction::ForSlot),
            ],
            "the per-peer bound runs first, the slot eviction only once the cap is full"
        );
        assert_eq!(h.c.reserves.load(Ordering::SeqCst), 2, "one retry after the eviction");
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(controls(&h), vec![json!({"type": "pty-open-ack", "sid": SID})]);
    }

    /// Negative control for the test above: with a free slot nothing beyond the
    /// per-peer bound is evicted.
    #[tokio::test]
    async fn a_free_slot_asks_only_for_the_per_peer_bound() {
        let mut h = harness(true).await;
        h.c.detached_to_evict.store(true, Ordering::SeqCst);
        open(&mut h, &open_frame("client-1", false)).await;
        assert_eq!(
            h.c.evictions.lock().unwrap().as_slice(),
            &[(SESSION.to_string(), super::Eviction::PerPeerCap)]
        );
        assert_eq!(h.c.reserves.load(Ordering::SeqCst), 1);
        assert!(h.c.detached_to_evict.load(Ordering::SeqCst), "the detached shell survived");
    }

    #[tokio::test]
    async fn sid_collision_is_refused_before_the_reservation_and_the_ack() {
        let mut h = harness(true).await;
        let _keep = pre_register(&mut h).await;
        open(&mut h, &open_frame("client-1", false)).await;

        assert_eq!(
            h.c.reserves.load(Ordering::SeqCst),
            0,
            "a stream another owner already holds is refused before any resource is taken"
        );
        assert_eq!(
            controls(&h),
            vec![json!({"type": "l2-close", "sid": SID, "err": "sid in use"})]
        );
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(h.muxes[PID].live_sids().await, vec![SID]);
        assert!(h.bindings.is_empty());
    }

    #[tokio::test]
    async fn resume_without_a_session_closes_before_cap_and_collision() {
        let mut h = harness(false).await;
        let _keep = pre_register(&mut h).await;
        open(&mut h, &open_frame("client-1", true)).await;

        assert_eq!(
            controls(&h),
            vec![json!({"type": "l2-close", "sid": SID, "err": NO_SUCH_SESSION})]
        );
        assert_eq!(
            h.c.reserves.load(Ordering::SeqCst),
            0,
            "a resume close is decided before the cap is consulted"
        );
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reattach_attaches_and_never_spawns() {
        let mut h = harness(true).await;
        insert_live(&h, SESSION);
        open(&mut h, &open_frame("client-1", false)).await;

        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(
            h.c.reserves.load(Ordering::SeqCst),
            0,
            "a reattach takes no PTY slot"
        );
        assert_eq!(
            controls(&h),
            vec![json!({"type": "pty-open-ack", "sid": SID})]
        );
        assert_eq!(h.bindings[PID][&SID], SESSION);
    }

    #[tokio::test]
    async fn close_only_resolves_ids_this_link_opened() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);

        // Link B presents link A's scoped value, then A's raw client id.
        // Neither is in B's own bindings, so B may end/forget nothing.
        let host = h.conn.host.clone();
        h.conn.links.insert(
            PID_B.into(),
            link(
                PID_B,
                Arc::new(CaptureTransport::default()),
                "phone-b",
                host,
            ),
        );
        for presented in [SESSION, "client-1"] {
            pty_close(
                &h.ports,
                PID_B,
                &json!({"type": "pty-close", "session": presented}),
                &h.muxes,
                &mut h.bindings,
            )
            .await;
            assert_eq!(
                h.c.ends.load(Ordering::SeqCst),
                0,
                "link B cannot end link A's shell with {presented:?}"
            );
            assert_eq!(h.c.forgets.load(Ordering::SeqCst), 0);
        }
        assert!(
            !h.live.lock().unwrap().is_empty(),
            "link A's session is untouched"
        );
        assert_eq!(h.bindings[PID][&SID], SESSION, "A's binding is untouched");

        // A's own raw client id still closes A's session.
        pty_close(
            &h.ports,
            PID,
            &json!({"type": "pty-close", "session": "client-1"}),
            &h.muxes,
            &mut h.bindings,
        )
        .await;
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.forgets.load(Ordering::SeqCst), 1);
    }

    /// #927: the initiator closing its PTY stream (`l2-close`, no `pty-close`)
    /// detaches the session, so the idle reaper and the per-peer bound apply.
    /// It used to stay bound to the dead sid: never detached, never reaped.
    #[tokio::test]
    async fn an_initiator_stream_close_detaches_its_session() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        assert_eq!(h.c.detaches.load(Ordering::SeqCst), 0);

        super::pty_stream_closed(&h.ports, PID, SID, &h.muxes, &mut h.bindings).await;
        // What the dispatcher does next: the mux handles the close itself.
        h.muxes[PID].on_close(SID, None).await;

        assert_eq!(h.c.detaches.load(Ordering::SeqCst), 1, "the attachment is over");
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0, "a stream close is not a hangup");
        assert!(h.bindings.get(PID).map_or(true, |m| m.is_empty()));
        assert_eq!(h.muxes[PID].live_streams().await, 0);
        // Still live for a reattach on a later link.
        assert!(h.live.lock().unwrap().contains_key(SESSION));
    }

    /// Negative controls: a close for a stream this PTY does not own (another
    /// kind of stream, or a binding left stale over a reused sid) detaches
    /// nothing.
    #[tokio::test]
    async fn a_close_for_a_stream_the_session_does_not_own_detaches_nothing() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        // An unrelated (forward/mount) stream on the same link.
        let _keep = pre_register_sid(&mut h, SID + 1).await;
        super::pty_stream_closed(&h.ports, PID, SID + 1, &h.muxes, &mut h.bindings).await;
        assert_eq!(h.c.detaches.load(Ordering::SeqCst), 0);
        assert_eq!(h.bindings[PID][&SID], SESSION, "the PTY binding is untouched");

        // A stale binding: the sid now names a stream the session does not own.
        h.bindings.get_mut(PID).unwrap().insert(SID + 1, SESSION.to_string());
        super::pty_stream_closed(&h.ports, PID, SID + 1, &h.muxes, &mut h.bindings).await;
        assert_eq!(h.c.detaches.load(Ordering::SeqCst), 0);
        assert!(!h.bindings[PID].contains_key(&(SID + 1)), "the stale entry is pruned");
    }

    #[tokio::test]
    async fn close_then_open_with_the_same_session_spawns_fresh_and_never_reattaches() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);

        // The client closes the shell (the ✕ / unmount path). `end()` is
        // asynchronous, so the handle is still in the map until `forget`.
        pty_close(
            &h.ports,
            PID,
            // The browser sends its RAW client id, not the device-scoped key
            // admission stored.
            &json!({"type": "pty-close", "session": "client-1"}),
            &h.muxes,
            &mut h.bindings,
        )
        .await;
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.forgets.load(Ordering::SeqCst), 1);
        assert!(h.live.lock().unwrap().is_empty(), "the id is forgotten");
        assert!(h.bindings.get(PID).map_or(true, |m| m.is_empty()));
        assert_eq!(
            h.muxes[PID].live_streams().await,
            0,
            "pty-close releases its own stream and resizer"
        );

        // PTY sids are monotonic, so the reopened terminal uses the next sid.
        // Re-opening the SAME stable session id must spawn a fresh shell (not
        // reattach to the dying handle), and the retired sid must not be
        // reusable for a new stream.
        open(
            &mut h,
            &open_frame_sid("client-1", false, SID + 1),
        )
        .await;
        assert_eq!(
            h.c.spawns.load(Ordering::SeqCst),
            2,
            "close->reopen spawns a fresh shell"
        );
        assert_eq!(
            h.c.attaches.load(Ordering::SeqCst),
            0,
            "close->reopen never takes the reattach path"
        );
        assert_eq!(h.c.forgets.load(Ordering::SeqCst), 1);
        assert_eq!(h.bindings[PID][&(SID + 1)], SESSION);
        open(&mut h, &open_frame("client-1", false)).await;
        assert!(
            controls(&h)
                .iter()
                .any(|v| v["type"] == "l2-close" && v["err"] == "sid retired"),
            "a retired sid must be refused by name"
        );
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn sixty_four_same_session_reattachments_keep_one_attachment_and_one_shell() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;

        let shell = h.live.lock().unwrap()[SESSION].clone();
        let shell_ptr = Arc::as_ptr(&shell);

        for i in 1..=64u32 {
            let sid = SID + i;
            open(
                &mut h,
                &open_frame_sid("client-1", false, sid),
            )
            .await;

            assert_eq!(
                h.muxes[PID].live_sids().await,
                vec![sid],
                "reattach {i} left an old stream registered"
            );
            assert_eq!(
                h.muxes[PID].live_resizers().await,
                1,
                "reattach {i} left an old resizer registered"
            );
            assert_eq!(
                h.bindings[PID].len(),
                1,
                "reattach {i} left an old binding"
            );
            assert_eq!(h.bindings[PID][&sid], SESSION);
        }

        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1, "same shell identity");
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 64);
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
        assert_eq!(
            Arc::as_ptr(&h.live.lock().unwrap()[SESSION]),
            shell_ptr,
            "the persistent session was never replaced"
        );
        assert_eq!(
            h.muxes[PID].live_streams().await,
            1,
            "64 reattachments still occupy exactly one stream"
        );
    }

    #[tokio::test]
    async fn replacement_at_cap_frees_its_own_slot_and_preserves_unrelated_streams() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;

        // Seven unrelated streams + our own attachment = the cap (8).
        let unrelated: Vec<u32> = (10..17).map(|n| SID + n).collect();
        let mut keep = Vec::new();
        for sid in &unrelated {
            keep.push(pre_register_sid(&mut h, *sid).await);
        }
        assert_eq!(h.muxes[PID].live_streams().await, l2::MAX_STREAMS_PER_LINK);

        let replacement = SID + 20;
        open(
            &mut h,
            &open_frame_sid("client-1", false, replacement),
        )
        .await;

        let mut live = h.muxes[PID].live_sids().await;
        live.sort_unstable();
        let mut expected = unrelated.clone();
        expected.push(replacement);
        expected.sort_unstable();
        assert_eq!(live, expected, "only our old sid was replaced");
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
        assert_eq!(h.bindings[PID].len(), 1);
        assert_eq!(h.bindings[PID][&replacement], SESSION);
        assert!(
            !h.bindings[PID].contains_key(&SID),
            "the superseded binding is gone"
        );
    }

    #[tokio::test]
    async fn full_cap_of_unrelated_streams_refuses_without_stealing() {
        let mut h = harness(true).await;
        let mut keep = Vec::new();
        for n in 0..l2::MAX_STREAMS_PER_LINK as u32 {
            keep.push(pre_register_sid(&mut h, SID + 100 + n).await);
        }
        let before = h.muxes[PID].live_sids().await;

        open(&mut h, &open_frame("client-1", false)).await;

        assert_eq!(
            controls(&h),
            vec![json!({"type": "l2-close", "sid": SID, "err": l2::pty_link_full_reason()})]
        );
        assert_eq!(h.muxes[PID].live_sids().await.len(), before.len());
        for sid in &before {
            assert!(h.muxes[PID].live_sids().await.contains(sid));
        }
        assert!(h.bindings.is_empty());
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(h.c.reserves.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn duplicate_same_sid_is_idempotent_and_same_sid_collision_is_named() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        open(&mut h, &open_frame("client-1", false)).await;

        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(
            h.c.attaches.load(Ordering::SeqCst),
            1,
            "the duplicate open reattached the same shell once"
        );
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
        assert_eq!(h.muxes[PID].live_sids().await, vec![SID]);
        assert_eq!(h.muxes[PID].live_resizers().await, 1);
        assert_eq!(h.bindings[PID].len(), 1);

        // A DIFFERENT exact session key naming the live sid is refused, and
        // neither the first shell nor its stream is closed.
        const SESSION_B: &str = "0505050505050505050505050505050505050505050505050505050505050505\u{1}client-2";
        insert_live(&h, SESSION_B);
        open(&mut h, &open_frame("client-2", false)).await;

        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
        assert_eq!(h.c.detaches.load(Ordering::SeqCst), 0);
        assert_eq!(h.muxes[PID].live_sids().await, vec![SID]);
        assert_eq!(h.bindings[PID][&SID], SESSION);
        assert!(controls(&h)
            .iter()
            .any(|v| v["type"] == "l2-close" && v["err"] == "sid in use"));

        // The same device's second client can attach on its own sid; the first
        // client's shell and stream stay live.
        open(
            &mut h,
            &open_frame_sid("client-2", false, SID + 1),
        )
        .await;
        let mut live = h.muxes[PID].live_sids().await;
        live.sort_unstable();
        assert_eq!(live, vec![SID, SID + 1]);
        assert_eq!(h.bindings[PID][&SID], SESSION);
        assert_eq!(h.bindings[PID][&(SID + 1)], SESSION_B);
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn stale_same_key_binding_cannot_make_open_drop_a_foreign_stream() {
        let mut h = harness(true).await;
        // Natural-exit window: the binding outlived its stream, and a foreign
        // forward/mount stream now owns the sid. The binding map is deliberately
        // seeded; the PTY never owned a live stream here.
        let _foreign = pre_register_sid(&mut h, SID).await;
        h.bindings
            .entry(PID.into())
            .or_default()
            .insert(SID, SESSION.into());

        open(&mut h, &open_frame("client-1", false)).await;

        assert!(
            controls(&h)
                .iter()
                .any(|v| v["type"] == "l2-close" && v["err"] == "sid in use"),
            "a foreign stream reusing the sid must be refused"
        );
        assert!(
            h.muxes[PID].has_stream(SID).await,
            "the foreign stream must not be dropped just because a stale binding named its sid"
        );
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 0);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 0);

        // Superseding the stale binding on ANOTHER sid also leaves the foreign
        // stream alone (the old sid is not this session's stream any more).
        open(
            &mut h,
            &open_frame_sid("client-1", false, SID + 1),
        )
        .await;
        let mut live = h.muxes[PID].live_sids().await;
        live.sort_unstable();
        assert_eq!(live, vec![SID, SID + 1]);
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 0);
        assert_eq!(h.bindings[PID].len(), 1);
        assert_eq!(h.bindings[PID][&(SID + 1)], SESSION);
    }

    #[tokio::test]
    async fn duplicate_after_reattach_is_idempotent_and_retired_sid_is_named() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        open(
            &mut h,
            &open_frame_sid("client-1", false, SID + 1),
        )
        .await;
        assert_eq!(h.muxes[PID].live_sids().await, vec![SID + 1]);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 1);

        // Duplicate of the CURRENT sid: reattach the same stream, no churn.
        let streams_before = h.muxes[PID].live_streams().await;
        open(
            &mut h,
            &open_frame_sid("client-1", false, SID + 1),
        )
        .await;
        assert_eq!(h.muxes[PID].live_streams().await, streams_before);
        assert_eq!(h.muxes[PID].live_sids().await, vec![SID + 1]);
        assert_eq!(h.muxes[PID].live_resizers().await, 1);
        assert_eq!(h.bindings[PID].len(), 1);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 2);
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);

        // The superseded sid is retired: naming it again is refused by name and
        // cannot disturb the current generation.
        open(&mut h, &open_frame("client-1", false)).await;
        assert!(controls(&h)
            .iter()
            .any(|v| v["type"] == "l2-close" && v["err"] == "sid retired"));
        assert_eq!(h.muxes[PID].live_sids().await, vec![SID + 1]);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn pty_close_ignores_a_stale_binding_over_a_foreign_stream() {
        let mut h = harness(true).await;
        // A stale binding names a sid that a foreign (forward/mount) stream now
        // owns. The bound session is still live, so an unguarded close would
        // end it and drop somebody else's stream.
        let _foreign = pre_register_sid(&mut h, SID).await;
        insert_live(&h, SESSION);
        h.bindings
            .entry(PID.into())
            .or_default()
            .insert(SID, SESSION.into());

        pty_close(
            &h.ports,
            PID,
            &json!({"type": "pty-close", "session": "client-1"}),
            &h.muxes,
            &mut h.bindings,
        )
        .await;

        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0, "foreign stream's owner must not be ended");
        assert_eq!(h.c.forgets.load(Ordering::SeqCst), 0);
        assert!(
            h.muxes[PID].has_stream(SID).await,
            "pty-close must not drop a stream the binding no longer owns"
        );
        assert!(
            h.bindings.get(PID).map_or(true, |m| m.is_empty()),
            "the stale binding is removed"
        );
    }

    #[tokio::test]
    async fn different_session_reusing_a_stale_binding_sid_is_told_retired_not_foreign() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        h.muxes[PID].drop_pty(SID).await; // natural-exit window: binding remains
        const SESSION_B: &str = "0505050505050505050505050505050505050505050505050505050505050505\u{1}client-2";
        insert_live(&h, SESSION_B);

        open(&mut h, &open_frame("client-2", false)).await;

        assert!(
            controls(&h)
                .iter()
                .any(|v| v["type"] == "l2-close" && v["err"] == "sid retired"),
            "the stale binding is removed, and the monotonic rule names the real reason"
        );
        assert!(!controls(&h)
            .iter()
            .any(|v| v["type"] == "l2-close" && v["err"] == "sid in use"));
        assert!(h.bindings.get(PID).map_or(true, |m| m.is_empty()));
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);

        // The next monotonic sid works for the other client.
        open(
            &mut h,
            &open_frame_sid("client-2", false, SID + 1),
        )
        .await;
        assert_eq!(h.bindings[PID][&(SID + 1)], SESSION_B);
    }

    #[tokio::test]
    async fn different_session_can_reuse_a_sid_after_only_a_stale_binding_remains() {
        let mut h = harness(true).await;
        // The stale entry is the only trace of the old owner; no live stream or
        // PTY watermark exists for this sid.
        h.bindings
            .entry(PID.into())
            .or_default()
            .insert(SID, SESSION.into());
        const SESSION_B: &str = "0505050505050505050505050505050505050505050505050505050505050505\u{1}client-2";
        insert_live(&h, SESSION_B);

        open(&mut h, &open_frame("client-2", false)).await;

        assert_eq!(h.muxes[PID].live_sids().await, vec![SID]);
        assert_eq!(h.bindings[PID][&SID], SESSION_B);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_host_without_end_notification_releases_the_stream_immediately() {
        struct DefaultCleanupSession;
        impl PtySession for DefaultCleanupSession {
            fn as_any(&self) -> &dyn Any {
                self
            }
            fn attach(&self, _t: Arc<dyn Transport>, _sid: u32, _resume_from: Option<u64>) {}
            fn resize(&self, _cols: u16, _rows: u16) {}
            fn detach(&self) {}
            fn end(&self) {}
        }

        let mux = Mux::new(Arc::new(CaptureTransport::default()), Arc::new(AllowHost::new()));
        let sid = SID + 40;
        let _rx = mux.register_pty_stream(sid, SESSION.into()).await.unwrap();
        let (rtx, _rrx) = tokio::sync::mpsc::unbounded_channel::<(u16, u16)>();
        mux.register_resizer(sid, rtx).await;
        let sess: Arc<dyn PtySession> = Arc::new(DefaultCleanupSession);

        install_end_cleanup(&mux, sid, &sess).await;

        assert_eq!(
            mux.live_streams().await,
            0,
            "a default host cannot notify, so the caller must release now"
        );
        assert_eq!(mux.live_resizers().await, 0);
    }

    #[tokio::test]
    async fn cross_device_same_raw_client_id_cannot_replace_another_device() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;

        add_link(&mut h, PID_B, "phone-b");
        const SESSION_B: &str = "0606060606060606060606060606060606060606060606060606060606060606\u{1}client-1";
        insert_live(&h, SESSION_B);
        // Same raw client id AND same wire sid, but on another device's link:
        // the scoped keys differ, so neither map entry may be superseded.
        open_on(&mut h, PID_B, &open_frame("client-1", false)).await;

        assert_eq!(h.muxes[PID].live_sids().await, vec![SID]);
        assert_eq!(h.muxes[PID_B].live_sids().await, vec![SID]);
        assert_eq!(h.bindings[PID][&SID], SESSION);
        assert_eq!(h.bindings[PID_B][&SID], SESSION_B);
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.attaches.load(Ordering::SeqCst), 1);
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cross_link_reattach_moves_the_attachment_and_old_link_events_cannot_detach_it() {
        let mut h = harness(true).await;
        insert_live(&h, SESSION);
        open(&mut h, &open_frame("client-1", false)).await;

        add_link(&mut h, PID_B, "phone");
        let new_sid = SID + 1;
        open_on(
            &mut h,
            PID_B,
            &open_frame_sid("client-1", false, new_sid),
        )
        .await;

        assert_eq!(
            h.muxes[PID].live_streams().await,
            0,
            "the old link's stream was released"
        );
        assert_eq!(h.muxes[PID_B].live_sids().await, vec![new_sid]);
        assert!(!h.bindings.contains_key(PID));
        assert_eq!(h.bindings[PID_B][&new_sid], SESSION);

        // The old link's teardown and a stale close must not detach/end the
        // session now owned by link B.
        super::retire_link(&h.ports, PID, &mut h.muxes, &mut h.bindings).await;
        super::pty_close(
            &h.ports,
            PID,
            &json!({"type": "pty-close", "session": "client-1"}),
            &h.muxes,
            &mut h.bindings,
        )
        .await;

        assert_eq!(h.c.detaches.load(Ordering::SeqCst), 0);
        assert_eq!(h.c.ends.load(Ordering::SeqCst), 0);
        assert_eq!(h.muxes[PID_B].live_sids().await, vec![new_sid]);
        assert_eq!(h.bindings[PID_B][&new_sid], SESSION);
    }

    #[tokio::test]
    async fn old_attachment_pump_delivers_no_input_after_takeover() {
        let mut h = harness(true).await;
        insert_live(&h, SESSION);
        open(&mut h, &open_frame("client-1", false)).await;

        let new_sid = SID + 1;
        open(
            &mut h,
            &open_frame_sid("client-1", false, new_sid),
        )
        .await;

        h.muxes[PID]
            .on_frame(SID, bytes::Bytes::from_static(b"OLD"))
            .await;
        h.muxes[PID]
            .on_frame(new_sid, bytes::Bytes::from_static(b"NEW"))
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let inputs = h.c.inputs.lock().unwrap().clone();
        assert!(
            inputs.iter().all(|(seq, _)| *seq == 2),
            "an old attachment's input pump still consumed bytes: {inputs:?}"
        );
        assert!(
            inputs.iter().any(|(_, bytes)| bytes.as_slice() == b"NEW"),
            "the current attachment did not receive its input: {inputs:?}"
        );
        assert!(
            !inputs.iter().any(|(_, bytes)| bytes.as_slice() == b"OLD"),
            "a frame for the superseded sid reached a pump: {inputs:?}"
        );
    }

    #[tokio::test]
    async fn natural_session_end_and_explicit_close_release_stream_and_resizer() {
        let mut h = harness(true).await;
        open(&mut h, &open_frame("client-1", false)).await;
        let sess = h.live.lock().unwrap()[SESSION].clone();
        assert_eq!(h.muxes[PID].live_streams().await, 1);

        // Natural shell exit: the host session task calls the cleanup installed
        // by the library, with no receive-loop event to help it.
        sess.finish();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(
            h.muxes[PID].live_streams().await,
            0,
            "natural exit leaked its mux stream"
        );
        assert_eq!(
            h.muxes[PID].live_resizers().await,
            0,
            "natural exit leaked its resizer"
        );

        // The stale binding is superseded on the next open of the same key,
        // which spawns fresh because the backend no longer has a live session.
        h.live.lock().unwrap().remove(SESSION);
        open(
            &mut h,
            &open_frame_sid("client-1", false, SID + 1),
        )
        .await;
        assert_eq!(h.c.spawns.load(Ordering::SeqCst), 2);
        assert_eq!(h.muxes[PID].live_sids().await, vec![SID + 1]);
        assert_eq!(h.bindings[PID].len(), 1);

        // Explicit close releases the attachment immediately; it does not wait
        // for the peer's l2-close or for the link to die.
        super::pty_close(
            &h.ports,
            PID,
            &json!({"type": "pty-close", "session": "client-1"}),
            &h.muxes,
            &mut h.bindings,
        )
        .await;
        assert_eq!(h.muxes[PID].live_streams().await, 0);
        assert_eq!(h.muxes[PID].live_resizers().await, 0);
        assert!(h.bindings.get(PID).map_or(true, |m| m.is_empty()));
    }
}

#[cfg(all(test, not(feature = "pty-server")))]
mod reduced_tests {
    use super::*;

    #[test]
    fn reduced_pty_open_closes_with_a_named_unavailable_error() {
        let (sid, close) = pty_unavailable_close(&json!({
            "type": "pty-open",
            "sid": 0x8000_0101u32,
            "session": "client-1",
        }))
        .expect("a well-formed pty-open gets an explicit close");
        assert_eq!(sid, 0x8000_0101u32);
        assert_eq!(close["type"], "l2-close");
        assert_eq!(close["sid"], 0x8000_0101u32);
        assert!(close["err"]
            .as_str()
            .unwrap()
            .contains("pty receive is not available in this build"));
    }

    #[test]
    fn reduced_pty_open_ignores_a_non_l2_sid() {
        for sid in [7u64, 0u64, u32::MAX as u64 + 1] {
            assert!(
                pty_unavailable_close(&json!({
                    "type": "pty-open",
                    "sid": sid,
                    "session": "client-1",
                }))
                .is_none(),
                "sid {sid} is not a valid L2-half stream"
            );
        }
    }
}
