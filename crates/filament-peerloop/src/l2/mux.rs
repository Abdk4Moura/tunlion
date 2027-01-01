//! L2 WIRE + MUX: the stream-id vocabulary and the multiplexer that routes
//! inbound control and data frames to per-stream pipes.
//!
//! This is the host-free core of `cli/src/l2.rs`: it decides what a stream id
//! means, allocates them, registers pipes, enforces the per-link cap and the
//! localhost-only acceptor rule, and pumps bytes between the transport and a
//! local socket. It owns no terminal, reads no settings, and does not build or
//! close links.
//!
//! The host edges go through `host::HostServices`, never through the CLI:
//!   * `connect_local_stream` is the acceptor's dial. A peer asks for a local
//!     target; only the host can open a socket here, and its inert default
//!     REFUSES. The loopback check and the operator allowlist stay in
//!     `accept_control` and its caller, respectively.
//!   * `live_session_cut` is the mid-session revocation/expiry re-check a
//!     served stream runs. The host names the cut and its exact reason; an inert
//!     host has no opinion, and an unidentified peer (`idev == None`) is never
//!     cut here.
//!   * a stream admitted by the access engine carries its question
//!     ([`StreamRecheck`]) and asks it again on the same tick: a stream ends
//!     when the engine no longer allows it.
//!
//! Everything else is pure policy over the `Transport` trait. Nothing in this
//! file calls back into the CLI.

use crate::link_manager::liveness::writable;
use anyhow::Result;
use bytes::Bytes;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::task::AbortHandle;

use crate::host::{HostServices, LiveCutCause};
use filament_transport::hooks;
use filament_transport::net::Transport;

/// L2 stream ids live in the HIGH half of the u32 sid space (`sid | 0x8000_0000`)
/// so they can NEVER collide with file-transfer sids (which start at 0 and count
/// up). A single link can therefore carry file transfers (low sids) and L2
/// streams (high sids) at once; the read loop in net.rs hands both to `Ev::Chunk`
/// and the dispatcher splits on this bit.
pub const L2_SID_BASE: u32 = 0x8000_0000;

/// Is this a high-half (L2) stream id? The hot-path discriminator the recv loop
/// uses to route an `Ev::Chunk` to the mux vs. the file-transfer logic.
#[inline]
pub fn is_l2_sid(sid: u32) -> bool {
    sid & L2_SID_BASE != 0
}

/// The refusal an acceptor sends when the peer's open names a sid already
/// live on the link (for example our own stream on a mis-roled link, where
/// both ends allocate from the same half). It says nothing about the target:
/// the initiator should fall back, not report it as the peer's answer.
pub const SID_IN_USE: &str = "sid in use";

/// The role bit `alloc_sid` sets on the answerer's sids.
const SID_ANSWERER_BIT: u32 = 0x4000_0000;

/// Is `sid` an L2 sid in the PEER's half of link `t`? The two ends are meant
/// to allocate from disjoint halves (see [`Mux::alloc_sid`]), so a peer's
/// open normally names a sid in its own half.
#[inline]
pub fn is_peer_sid(t: &dyn Transport, sid: u32) -> bool {
    is_l2_sid(sid) && ((sid & SID_ANSWERER_BIT != 0) != t.sid_answerer())
}

/// Inbound opens that named an L2 sid in THIS end's half, since start.
static OUR_HALF_OPENS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many inbound opens named a sid in this end's half (daemon status
/// `our_half_sid_opens`). Non-zero means some link's two ends did not take
/// opposite sid roles (or a peer is misbehaving).
pub fn our_half_sid_opens() -> u64 {
    OUR_HALF_OPENS.load(Ordering::Relaxed)
}

/// Every inbound open calls this with the sid the peer chose. A sid in THIS
/// end's half is still ACCEPTED: the WebRTC fallback and the legacy role
/// election can leave both ends with the same role, and refusing would break
/// shells and forwards on such a link. It is logged and counted so mis-roled
/// links are visible, and [`Mux`] never lets such a sid move this end's PTY
/// watermark (see `note_pty_sid`), so it cannot fence our own allocations.
///
/// The cost on such a link: the peer's PTY sids get no reuse fence. A delayed
/// duplicate `pty-open` after a detach can reattach, and a stale `l2-close`
/// can close a later stream of ours on the same sid; data is never misrouted.
/// [`our_half_sid_opens`] tracks how often this happens.
pub fn note_inbound_sid(t: &dyn Transport, sid: u32, what: &str) {
    if is_l2_sid(sid) && !is_peer_sid(t, sid) {
        OUR_HALF_OPENS.fetch_add(1, Ordering::Relaxed);
        hooks::debug(&format!(
            "l2: peer opened {what} with sid {sid:#x} in this end's half (link roles not opposite?); accepted"
        ));
    }
}

/// The honest refusal sent for an inbound `l2-open` when this build has no
/// inbound forward server compiled (`forward-server` off). It is a named
/// protocol refusal, not a silent accept or a bare drop.
pub const FORWARD_SERVER_UNAVAILABLE: &str = "forward server is not available in this build";

/// Parse a stream id from an inbound control message's `sid` field, REFUSING a
/// value that does not fit in u32 instead of silently truncating it. A bare
/// `as_u64().unwrap_or(0) as u32` cast both defaults a MISSING sid to 0 and
/// WRAPS an oversized one (e.g. `0x1_8000_0000 as u32 == 0x8000_0000`), which
/// would let a peer forge a value that passes `is_l2_sid` yet aliases a live
/// sid. Returns `None` for a missing field OR an out-of-range value; every
/// caller must deny/ignore the open in that case, never default to 0.
pub fn wire_sid(v: &Value) -> Option<u32> {
    u32::try_from(v["sid"].as_u64()?).ok()
}

/// Per-stream pipe item: `Some(bytes)` = data; `None` = clean half-close/EOF
/// (an empty 4-byte data frame). A RST/abort is signalled out-of-band by
/// dropping the whole stream entry (writer wakes on a closed channel), distinct
/// from `None` so a reset is never mistaken for an orderly EOF.
pub type PipeItem = Option<Bytes>;
type StreamTx = mpsc::Sender<PipeItem>;

/// Liveness handle for one stream's two pumps. Holding the read-pump's
/// `AbortHandle` is what makes teardown actually work: `socket_to_dc` parks in
/// `rd.read()` and will NOT wake just because we drop its peer channel, so on
/// data-channel death / l2-close we must abort it explicitly (design §3.5).
struct StreamHandle {
    tx: StreamTx,
    read_pump: Option<AbortHandle>,
    /// Monotonic identity for THIS registration. A sid can be reused after its
    /// stream is torn down; a detached session's late cleanup must only free
    /// the stream it actually owned, never a newer generation that reused the
    /// same sid.
    generation: u64,
    /// PTY session key that owns this stream, when this is a PTY attachment.
    /// Forward/mount/exec streams are `None`. The PTY open path uses this to
    /// tell its own superseded attachment apart from an unrelated stream that
    /// happens to reuse the same sid; a stale binding must never make it drop
    /// somebody else's stream.
    owner: Option<String>,
}

/// H-1 (DoS): per-link cap on concurrently live streams (file + L2 + PTY share
/// the `streams` table). Beyond this an `l2-open`/`pty-open` is refused. A
/// generous bound, interactive use needs only a handful, that still stops a
/// flaky/hostile paired device from spawning unbounded threads/sockets.
pub const MAX_STREAMS_PER_LINK: usize = 8;

/// What the acceptor answered to an initiator's open (mount-open / pty-open).
/// One channel per stream id, shared by every verb, so a new open kind inherits
/// the denial path instead of silently starting without one (the lesson of the
/// mount-only `mount_ack_tx`, which left pty with no way to learn why it was
/// refused).
pub enum OpenOutcome {
    /// The acceptor acked the open. The carried control JSON is the verb's ack
    /// payload (mount-open-ack carries `caps`; pty-open-ack carries nothing).
    Opened(serde_json::Value),
    /// The acceptor closed the stream with an explicit reason (a real refusal).
    Refused(crate::refusal::Refused),
    /// The stream closed with no ack and no reason: we never established that
    /// the peer opened anything.
    ClosedWithoutAck,
}

/// The multiplexer: routes inbound control/data frames to per-stream pipes and
/// owns stream-id allocation. Transport-agnostic, it rides above the trait.
pub struct Mux {
    transport: Arc<dyn Transport>,
    /// The host this mux asks for its two edges: the acceptor's local dial and
    /// the live-session cut. Owned by this instance and supplied by its caller.
    host: Arc<dyn HostServices>,
    streams: Mutex<HashMap<u32, StreamHandle>>,
    next_sid: AtomicU32,
    /// Identity source for [`StreamHandle::generation`]. Never reset.
    next_generation: std::sync::atomic::AtomicU64,
    /// Highest PTY wire sid ever registered on this link. PTY sids are
    /// MONOTONIC: a fresh attachment must use a strictly higher sid than every
    /// PTY registration this link has seen. A late `l2-close` for an old sid
    /// therefore cannot name a newer stream, and reusing a retired sid is
    /// refused instead of silently creating a second generation. Duplicate
    /// opens of the CURRENT live sid are handled idempotently before this
    /// watermark is consulted.
    ///
    ///
    /// Only the PEER's half has a watermark. PTY attachments are registered
    /// by the acceptor, so these are sids the peer chose; this end's own
    /// allocations are monotonic and never need fencing. A single watermark
    /// raised by every PTY let the answerer's first PTY (`0xC000_0000`)
    /// retire every sid the other end could allocate (`0x8000_000x`), and an
    /// inbound sid in OUR half (a mis-roled or misbehaving peer) could do the
    /// same; neither can move it now.
    ///
    /// Known gap: on a link where both ends took the SAME sid role (the WebRTC
    /// fallback answering a held offer, or the legacy role election), the
    /// peer's PTY sids fall in our half and get no reuse fence. A delayed
    /// duplicate `pty-open` after a detach can then reattach, and a stale
    /// `l2-close` can close a later stream of ours that took the same sid.
    /// Data is never misrouted to another stream. Such links are counted by
    /// [`our_half_sid_opens`].
    pty_high_water: AtomicU32,
    /// Acceptor only: sids we have seen `l2-open` for and accepted, so a late
    /// duplicate open is ignored. (Initiator allocates, so it can't double-open.)
    accepted: Mutex<HashMap<u32, ()>>,
    /// web-shell: per-sid PTY resize senders. H-1: owning these HERE (rather than
    /// in the main event loop) guarantees they are dropped on EVERY teardown path:
    /// inbound `l2-close` (`on_close`), the session task exit (`drop_pty`), and
    /// link/mux death (`shutdown_all`), closing the resizer-map leak.
    resizers: Mutex<HashMap<u32, mpsc::UnboundedSender<(u16, u16)>>>,
    /// per-sid oneshot senders delivering the acceptor's answer to an open back
    /// to the caller that issued it (mount-open via `open_mount_stream`, pty-open
    /// via `pty_attach_once`). pump_initiator receives the ack control message
    /// (mount-open-ack / pty-open-ack), resolves the sid, and sends `Opened`;
    /// an inbound l2-close (`on_close`) sends `Refused`/`ClosedWithoutAck`. The
    /// caller awaits the receiver. Shared across verbs and keyed by stream id, so
    /// a denial carries a reason for every open kind instead of just mount.
    open_ack_tx: Mutex<HashMap<u32, tokio::sync::oneshot::Sender<OpenOutcome>>>,
    /// A reason an inbound `l2-close` carried for a stream whose open waiter was
    /// already consumed (i.e. a mid-session close). A revoked peer loses a live
    /// shell/stream this way; the reason must reach the caller as a denial, not
    /// be swallowed into a clean close. Entries for streams that never read them
    /// linger only until link death (`shutdown_all`), bounded and harmless.
    close_err: Mutex<HashMap<u32, crate::refusal::Refused>>,
    /// Acceptor only: per-sid control channel into a served exec session
    /// (`exec-alive` heartbeats, `exec-signal` from the initiator). Keyed by
    /// the sid on THIS peer's mux, so one peer can never reach another's
    /// session. Bounded: a peer that floods heartbeats loses the extras, never
    /// the daemon's memory. Dropped with the stream on every teardown path.
    exec_ctl: Mutex<HashMap<u32, mpsc::Sender<ExecCtl>>>,
    /// INITIATOR side of a warm exec: per-sid control frames the peer sends
    /// back to an exec this daemon opened over an already-warm link
    /// (`exec-open-ack`, `exec-close`, `link-revoked`). The receive loop routes
    /// them here by (link pid, sid), exactly as it routes data frames to the
    /// stream pipes, so a warm exec needs no second listener on the shared
    /// event channel. Bounded and dropped with the stream.
    exec_init: Mutex<HashMap<u32, mpsc::Sender<Value>>>,
    /// Acceptor only: the output credit an exec initiator has granted, per
    /// served exec sid, as the cumulative `(stdout, stderr)` frame counts it
    /// has CONSUMED. The output pumps read it directly (not through the
    /// session loop), so a pump waiting for credit after the child exited
    /// still sees the grants that free it. A watch, not a queue: the values
    /// are cumulative, so a newer grant supersedes any older one and nothing
    /// can be lost to a full channel. Dropped with the stream.
    exec_credit: Mutex<HashMap<u32, tokio::sync::watch::Sender<(u64, u64)>>>,
    /// The `link-revoked` frame this link received, kept for the life of the
    /// mux. The per-exec channels above are bounded and lossy, so a warm exec
    /// that ends on a transport failure reads this before reporting one: a
    /// refusal recorded here outranks "the link died".
    revoked: std::sync::Mutex<Option<Value>>,
    /// Nonces this link has already answered with `link-revoked-ack`, so a
    /// repeated frame is answered once and a flood is capped
    /// (`MAX_REVOKED_ACKS`).
    acked_nonces: std::sync::Mutex<Vec<String>>,
    /// Stream ids this mux already closed via `drop_stream` / `drop_stream_if`
    /// / `shutdown_all`. Late in-flight frames arriving for a closed sid are
    /// dropped quietly instead of logging `frame for unknown sid`.
    closed_sids: std::sync::Mutex<std::collections::HashSet<u32>>,
    /// The muxes this one replaced on its link (`inherit`), kept while they
    /// still carry a live stream. A replaced path is drained, not cut: its
    /// sessions keep their mux and their path, and every frame or control
    /// naming one of their sids is handed to the mux that holds it, whichever
    /// path it arrived on. New opens are this mux's, on the live path.
    replaced: std::sync::Mutex<Vec<Arc<Mux>>>,
}

/// Every mux alive in this process, so the retirement of a replaced path can
/// ask whether a live session stream still rides it (`streams_ride`).
#[cfg(not(feature = "sim"))]
fn registry() -> &'static std::sync::Mutex<Vec<std::sync::Weak<Mux>>> {
    static R: std::sync::OnceLock<std::sync::Mutex<Vec<std::sync::Weak<Mux>>>> = std::sync::OnceLock::new();
    R.get_or_init(Default::default)
}

#[cfg(feature = "sim")]
fn registry() -> &'static std::sync::Mutex<Vec<std::sync::Weak<Mux>>> {
    thread_local! {
        static R: &'static std::sync::Mutex<Vec<std::sync::Weak<Mux>>> = Box::leak(Box::default());
    }
    R.with(|r| *r)
}

/// Does a live session stream (exec, forward, pty, mount, sync: anything
/// registered on a mux, or an open still waiting for its answer) ride the
/// transport `t`? A replaced path is closed only once none does.
pub async fn streams_ride(t: &Arc<dyn Transport>) -> bool {
    let muxes: Vec<Arc<Mux>> = {
        let mut r = registry().lock().unwrap_or_else(|p| p.into_inner());
        r.retain(|w| w.strong_count() > 0);
        r.iter().filter_map(std::sync::Weak::upgrade).collect()
    };
    for m in muxes {
        if crate::l2::same_transport(&m.transport, t) && m.carries_sessions().await {
            return true;
        }
    }
    false
}

impl Mux {
    /// A mux over `t` with an explicitly owned host. When attached to a `Conn`,
    /// pass that connection's host. For inert behavior, explicitly pass
    /// `Arc::new(NoHost)`; there is no process-wide host or implicit fallback.
    ///
    /// ```compile_fail
    /// use filament_peerloop::l2::mux::Mux;
    /// use filament_transport::net::Transport;
    /// use std::sync::Arc;
    /// fn missing_host(transport: Arc<dyn Transport>) {
    ///     let _ = Mux::new(transport);
    /// }
    /// ```
    pub fn new(t: Arc<dyn Transport>, host: Arc<dyn HostServices>) -> Arc<Self> {
        Self::with_host(t, host)
    }

    /// A mux with a host chosen by the caller, for an embedder that carries one
    /// per session. Equivalent to [`Self::new`].
    pub fn with_host(t: Arc<dyn Transport>, host: Arc<dyn HostServices>) -> Arc<Self> {
        let mux = Arc::new(Mux {
            transport: t,
            host,
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU32::new(0),
            next_generation: std::sync::atomic::AtomicU64::new(0),
            pty_high_water: AtomicU32::new(0),
            accepted: Mutex::new(HashMap::new()),
            resizers: Mutex::new(HashMap::new()),
            open_ack_tx: Mutex::new(HashMap::new()),
            close_err: Mutex::new(HashMap::new()),
            exec_ctl: Mutex::new(HashMap::new()),
            exec_init: Mutex::new(HashMap::new()),
            exec_credit: Mutex::new(HashMap::new()),
            revoked: std::sync::Mutex::new(None),
            acked_nonces: std::sync::Mutex::new(Vec::new()),
            closed_sids: std::sync::Mutex::new(std::collections::HashSet::new()),
            replaced: std::sync::Mutex::new(Vec::new()),
        });
        {
            let mut r = registry().lock().unwrap_or_else(|p| p.into_inner());
            r.retain(|w| w.strong_count() > 0);
            r.push(Arc::downgrade(&mux));
        }
        mux
    }

    /// Take over from `old`, the mux of a path this link replaced: its live
    /// sessions stay on it (and on its path) and are reached through this one
    /// (`replaced`). One that carries nothing is not kept.
    pub async fn inherit(&self, old: &Arc<Mux>) {
        let mut kept: Vec<Arc<Mux>> = std::mem::take(&mut *old.replaced.lock().unwrap_or_else(|p| p.into_inner()));
        kept.push(old.clone());
        let mut live = Vec::new();
        for m in kept {
            if m.carries_sessions().await {
                live.push(m);
            }
        }
        self.replaced.lock().unwrap_or_else(|p| p.into_inner()).extend(live);
    }

    /// Is anything of a session still registered here: a stream, an open
    /// waiting for its answer, an exec's control channel?
    async fn carries_sessions(&self) -> bool {
        !self.streams.lock().await.is_empty()
            || !self.open_ack_tx.lock().await.is_empty()
            || !self.exec_init.lock().await.is_empty()
            || !self.exec_ctl.lock().await.is_empty()
    }

    /// Does this mux hold anything for `sid`?
    async fn holds(&self, sid: u32) -> bool {
        self.streams.lock().await.contains_key(&sid)
            || self.open_ack_tx.lock().await.contains_key(&sid)
            || self.exec_init.lock().await.contains_key(&sid)
            || self.exec_ctl.lock().await.contains_key(&sid)
            || self.exec_credit.lock().await.contains_key(&sid)
            || self.resizers.lock().await.contains_key(&sid)
    }

    /// The replaced mux that holds `sid`, when this one does not: a session
    /// that was live when its path was replaced. None: `sid` is this mux's.
    async fn holder(&self, sid: u32) -> Option<Arc<Mux>> {
        let replaced: Vec<Arc<Mux>> = self.replaced.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if replaced.is_empty() || self.holds(sid).await {
            return None;
        }
        let mut found = None;
        let mut ended = Vec::new();
        for m in replaced {
            if found.is_none() && m.holds(sid).await {
                found = Some(m);
            } else if !m.carries_sessions().await {
                ended.push(Arc::as_ptr(&m) as usize);
            }
        }
        // A replaced mux whose sessions all ended is let go here, so it stops
        // costing every later frame a look and stops holding its path.
        if !ended.is_empty() {
            self.replaced
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain(|m| !ended.contains(&(Arc::as_ptr(m) as usize)));
        }
        found
    }

    pub fn transport(&self) -> Arc<dyn Transport> {
        self.transport.clone()
    }

    pub(crate) fn access_delegated_principal(&self, key: &[u8;32]) -> bool {
        self.host.delegated_access_for(key).is_some()
    }

    /// Continue `prev`'s sid numbering: a mux that replaces another for the
    /// same peer id (its link was replaced) must never hand out a sid the
    /// peer already saw on that peer id, which it fences as retired.
    pub fn continue_sids_from(&self, prev: &Mux) {
        self.next_sid.fetch_max(prev.next_sid.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    pub fn alloc_sid(&self) -> u32 {
        // Mask the counter to the low 30 bits so a long-lived link never escapes
        // into the L2 flag (0x80000000) OR the answerer-role bit (0x40000000).
        // The role bit keeps the two ends' sid spaces DISJOINT: each end allocates
        // with its own bit (opposite the peer's, via the deterministic `polite`
        // role), so a sid this end allocates can never equal one the peer
        // allocated - preventing cross-tunnel frame collisions when both ends open
        // L2 streams on one link (pty + warm-reuse forward, etc.).
        let n = self.next_sid.fetch_add(1, Ordering::Relaxed) & 0x3FFF_FFFF;
        let role = if self.transport.sid_answerer() {
            0x4000_0000
        } else {
            0
        };
        n | L2_SID_BASE | role
    }

    /// Register a stream's inbound pipe and return the receiver the socket-writer
    /// task drains. The read-pump handle is attached later via `set_read_pump`.
    ///
    /// COLLISION-SAFE: the sid is chosen by the PEER, so it can name a sid that
    /// is ALREADY live (its own earlier forward, a pty, a mount, ...). A bare
    /// `insert` would silently DISPLACE the existing `StreamHandle` and drop it;
    /// dropping is NOT closing (the orphaned `read_pump` is dropped WITHOUT
    /// `abort()`, so `socket_to_dc` stays parked in `rd.read()` leaking a
    /// pump+socket, while `streams.len()` stays flat and defeats the H-1 stream
    /// cap, and inbound frames for the sid are redirected to the new stream).
    /// So this REFUSES a sid that is already present and returns `None`; a peer
    /// reusing a live sid is a protocol error and the caller must deny the open.
    /// This is the single structural chokepoint every stream type inherits.
    pub async fn register(&self, sid: u32) -> Option<mpsc::Receiver<PipeItem>> {
        self.register_owned(sid, None).await
    }

    /// Register a PTY attachment and remember its exact session key. A later
    /// open for the same sid can then distinguish its own stream from an
    /// unrelated forward/mount stream before superseding anything.
    pub async fn register_pty_stream(
        &self,
        sid: u32,
        session_id: String,
    ) -> Option<mpsc::Receiver<PipeItem>> {
        self.register_owned(sid, Some(session_id)).await
    }

    async fn register_owned(
        &self,
        sid: u32,
        owner: Option<String>,
    ) -> Option<mpsc::Receiver<PipeItem>> {
        self.register_owned_generation(sid, owner, false).await.map(|(rx, _)| rx)
    }

    /// Agreement-owned streams capture their cleanup generation atomically with
    /// registration, including the shared cap, so cancellation cannot orphan a
    /// pipe while awaiting a second table lookup or remove a reused SID.
    pub async fn register_access_stream(&self, sid: u32) -> Option<(mpsc::Receiver<PipeItem>, u64)> {
        self.register_owned_generation(sid, None, true).await
    }

    async fn register_owned_generation(
        &self,
        sid: u32,
        owner: Option<String>,
        enforce_cap: bool,
    ) -> Option<(mpsc::Receiver<PipeItem>, u64)> {
        let mut streams = self.streams.lock().await;
        if enforce_cap && streams.len() >= MAX_STREAMS_PER_LINK { return None; }
        if streams.contains_key(&sid) {
            return None; // sid already live: refuse, do NOT overwrite/drop
        }
        let is_pty = owner.is_some();
        if self.pty_sid_retired(sid) {
            // Retired/lower PTY sid. This also fences OTHER stream kinds from
            // reusing it: a delayed `l2-close` for the old PTY must not land on
            // a newer forward/mount that took the same sid.
            return None;
        }
        let (tx, rx) = mpsc::channel::<PipeItem>(256);
        let generation = self
            .next_generation
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        streams.insert(
            sid,
            StreamHandle {
                tx,
                read_pump: None,
                generation,
                owner,
            },
        );
        if is_pty {
            self.note_pty_sid(sid);
        }
        Some((rx, generation))
    }

    async fn set_read_pump(&self, sid: u32, h: AbortHandle) {
        if let Some(s) = self.streams.lock().await.get_mut(&sid) {
            s.read_pump = Some(h);
        } else {
            // Stream already gone (raced with teardown), kill the orphan pump.
            h.abort();
        }
    }

    /// Register a stream's inbound pipe (public, for the PTY/mount acceptors which
    /// register BEFORE spawning the server, same pre-registration race fix as
    /// l2-open's dial path). Returns `None` if the sid is already live (see
    /// `register`): the caller MUST deny the open and must NOT proceed to set up
    /// the stream, or the collision hole re-opens.
    pub async fn register_stream(&self, sid: u32) -> Option<mpsc::Receiver<PipeItem>> {
        self.register(sid).await
    }

    /// Number of currently live streams on this link (file + L2 + PTY share the
    /// table). H-1: the acceptor checks this against `MAX_STREAMS_PER_LINK`
    /// before accepting a new `l2-open`/`pty-open`.
    pub async fn live_streams(&self) -> usize {
        self.streams.lock().await.len()
    }

    /// The sids currently registered on this link. The warm-verify paths use it
    /// to observe the stream they just opened; no caller may assume the order.
    pub async fn live_sids(&self) -> Vec<u32> {
        self.streams.lock().await.keys().copied().collect()
    }

    /// Number of live PTY resize senders. A resize sender is owned by the mux so
    /// it cannot outlive its stream; this exposes that bookkeeping to the
    /// teardown tests without handing out the map.
    pub async fn live_resizers(&self) -> usize {
        self.resizers.lock().await.len()
    }

    /// Arm the open waiter for `sid` and return the receiver. The caller does
    /// this BEFORE sending the open so an ack or close that races back cannot
    /// land in the gap; `take_open_ack` removes the sender when the ack arrives.
    pub async fn arm_open_ack(&self, sid: u32) -> oneshot::Receiver<OpenOutcome> {
        let (tx, rx) = oneshot::channel();
        self.open_ack_tx.lock().await.insert(sid, tx);
        rx
    }

    /// Take the open waiter for `sid`, if one is still armed, so the caller can
    /// deliver the ack payload to it.
    pub async fn take_open_ack(&self, sid: u32) -> Option<oneshot::Sender<OpenOutcome>> {
        self.open_ack_tx.lock().await.remove(&sid)
    }

    /// The acceptor acked a stream this end opened (`pty-open-ack`,
    /// `mount-open-ack`, `sync-open-ack`): hand the ack to the open's waiter,
    /// if one is armed. The one place an ack is delivered.
    pub async fn on_stream_open_ack(&self, sid: u32, ack: Value) {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.on_stream_open_ack(sid, ack)).await;
        }
        if let Some(tx) = self.take_open_ack(sid).await {
            let _ = tx.send(OpenOutcome::Opened(ack));
        }
    }

    /// True if accepting one more stream would exceed `MAX_STREAMS_PER_LINK`.
    pub async fn at_stream_cap(&self) -> bool {
        self.live_streams().await >= MAX_STREAMS_PER_LINK
    }

    /// Drop a stream and abort its read pump. Idempotent. Also drops any PTY
    /// resize sender for this sid (H-1: no resizer outlives its stream).
    pub async fn drop_stream(&self, sid: u32) {
        // Hold the stream table across the auxiliary removals. A NEW
        // registration needs this same lock, so it cannot slip in between "old
        // stream removed" and "old resizer/open-waiter/exec pipe removed" and
        // lose registrations that belong to the new generation.
        let mut streams = self.streams.lock().await;
        let removed = streams.remove(&sid);
        if removed.is_some() {
            self.closed_sids.lock().unwrap().insert(sid);
        }
        if removed.as_ref().is_some_and(|s| s.owner.is_some()) {
            self.note_pty_sid(sid);
        }
        self.resizers.lock().await.remove(&sid);
        self.open_ack_tx.lock().await.remove(&sid);
        self.exec_ctl.lock().await.remove(&sid);
        self.exec_init.lock().await.remove(&sid);
        self.exec_credit.lock().await.remove(&sid);
        drop(streams);
        if let Some(s) = removed {
            if let Some(h) = s.read_pump {
                h.abort();
            }
            // Dropping `s.tx` closes the pipe; the writer pump (dc_to_socket)
            // sees `recv()` return None and shuts the socket down.
        }
    }

    /// Is `sid` currently registered on this link? The PTY open path uses this
    /// to refuse a sid owned by a forward/mount/other stream BEFORE it drops
    /// anything for a superseded attachment.
    pub async fn has_stream(&self, sid: u32) -> bool {
        self.streams.lock().await.contains_key(&sid)
    }

    /// The identity of the registration currently holding `sid`, if any. A
    /// cleanup task records this and later calls [`Self::drop_stream_if`] so a
    /// sid reused by a newer attachment is never torn down by an older
    /// generation's exit.
    pub async fn stream_generation(&self, sid: u32) -> Option<u64> {
        self.streams.lock().await.get(&sid).map(|s| s.generation)
    }

    /// The PTY session key that owns `sid`, if the live stream is a PTY
    /// attachment. `None` means either no stream at all or a non-PTY stream
    /// (forward/mount/exec), which a PTY open must never displace.
    pub async fn stream_owner(&self, sid: u32) -> Option<String> {
        self.streams
            .lock()
            .await
            .get(&sid)
            .and_then(|s| s.owner.clone())
    }

    /// True when `sid` is at or below the highest PTY sid this link has ever
    /// registered. Such a sid may not start a NEW attachment; only an
    /// idempotent duplicate of the currently live one (checked first by the
    /// caller) is allowed. This is the wire-side guarantee that a delayed
    /// `l2-close` for an old sid cannot name a newer stream.
    ///
    /// A sid in THIS end's half is never retired: this end allocates it
    /// monotonically, and an inbound open there must not fence it.
    pub fn pty_sid_retired(&self, sid: u32) -> bool {
        !self.opened_here(sid) && sid <= self.pty_high_water.load(Ordering::Relaxed)
    }

    /// Raise the PTY watermark to at least `sid`, unless `sid` is in this
    /// end's half (see `pty_high_water`).
    fn note_pty_sid(&self, sid: u32) {
        if self.opened_here(sid) {
            return;
        }
        self.pty_high_water.fetch_max(sid, Ordering::Relaxed);
    }

    /// Drop `sid` only if it is still the SAME registration as `generation`.
    /// Unlike [`Self::drop_stream`], this is safe to call from a detached
    /// session's asynchronous teardown: a newer stream that reused the sid has
    /// a different generation and is left alone.
    pub async fn drop_stream_if(&self, sid: u32, generation: u64) {
        let mut streams = self.streams.lock().await;
        let removed = match streams.get(&sid) {
            Some(s) if s.generation == generation => streams.remove(&sid),
            _ => None,
        };
        let Some(s) = removed else { return };
        self.closed_sids.lock().unwrap().insert(sid);
        if s.owner.is_some() {
            self.note_pty_sid(sid);
        }
        // Still holding the stream table: a new registration for this sid
        // cannot appear until the old generation's aux entries are gone.
        self.resizers.lock().await.remove(&sid);
        self.open_ack_tx.lock().await.remove(&sid);
        self.exec_ctl.lock().await.remove(&sid);
        self.exec_init.lock().await.remove(&sid);
        self.exec_credit.lock().await.remove(&sid);
        drop(streams);
        if let Some(h) = s.read_pump {
            h.abort();
        }
        // Dropping `s.tx` closes the pipe; the host's input pump exits.
    }

    /// Register a PTY's resize sender (acceptor). Stored in the mux so it is freed
    /// on every teardown path with the stream, see `resizers`.
    pub async fn register_resizer(&self, sid: u32, tx: mpsc::UnboundedSender<(u16, u16)>) {
        self.resizers.lock().await.insert(sid, tx);
    }

    /// Deliver a `pty-resize` to the PTY task for `sid`, if it is still live.
    pub async fn resize_pty(&self, sid: u32, cols: u16, rows: u16) {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.resize_pty(sid, cols, rows)).await;
        }
        if let Some(tx) = self.resizers.lock().await.get(&sid) {
            let _ = tx.send((cols, rows));
        }
    }

    /// Free a PTY's stream + resize sender on a session task exit (the teardown path
    /// that does NOT come from an inbound `l2-close`). Idempotent.
    pub async fn drop_pty(&self, sid: u32) {
        let mut streams = self.streams.lock().await;
        let removed = streams.remove(&sid);
        if removed.is_some() {
            self.closed_sids.lock().unwrap().insert(sid);
        }
        if removed.as_ref().is_some_and(|s| s.owner.is_some()) {
            self.note_pty_sid(sid);
        }
        self.resizers.lock().await.remove(&sid);
        drop(streams);
    }

    /// Route an inbound data frame to its stream. Empty payload = clean EOF/FIN.
    /// Never parks: the send is try_send, so a stalled consumer cannot freeze
    /// the daemon recv loop that calls this (bulk stdin vs a non-reading
    /// child filled the 256-slot pipe and wedged every stream behind it).
    /// A full pipe resets the stream LOUDLY -- l2-close with an explicit
    /// reason, entry dropped -- so the initiator fails fast with a reason
    /// instead of hanging on silently lost bytes or wedging the daemon.
    /// Steady consumers never trip it (they drain continuously); only a
    /// genuinely stalled consumer with a full buffer does.
    pub async fn on_frame(&self, sid: u32, payload: Bytes) {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.on_frame(sid, payload)).await;
        }
        let tx = match self.streams.lock().await.get(&sid) {
            Some(s) => s.tx.clone(),
            None => {
                if self.closed_sids.lock().unwrap().contains(&sid) {
                    return;
                }
                // A frame for a sid this mux never opened: the session was torn down before
                // it arrived, so a close can be DELIVERED and still unactionable. To the caller
                // whose stream this was that is indistinguishable from never-delivered, and it
                // used to be silent. Behaviour is unchanged (the frame is dropped); what changes
                // is that a future occurrence leaves a trace instead of nothing.
                hooks::debug(&format!(
                    "l2: frame for unknown sid {sid} ({} bytes) dropped",
                    payload.len()
                ));
                return;
            }
        };
        let msg = if payload.is_empty() {
            None
        } else {
            Some(payload)
        };
        match tx.try_send(msg) {
            Ok(()) => {}
            // receiver gone => stream already torn down (same as before).
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                let _ = self
                    .transport
                    .send_control(&json!({
                        "type": "l2-close",
                        "sid": sid,
                        "err": "stream input flooded (consumer stalled)",
                    }))
                    .await;
                self.drop_stream(sid).await;
            }
        }
    }

    /// Deliver a liveness marker for `sid` when the acceptor's `l2-open-ack` lands.
    /// Warm-reuse verification (`verify_first_frame`) needs proof the held link still
    /// delivers BEFORE it commits the client. A server-speaks-first protocol supplies
    /// that proof itself (sshd's banner), but a CLIENT-speaks-first one (HTTP, most DB
    /// clients) sends no app bytes until the client does - so without this the verify
    /// window expired and a HEALTHY link was wrongly dropped as a zombie, making every
    /// `forward` connection fall to a fresh cold link (the "no extra presence" promise
    /// broke). The ack is an empty `Some`: `on_frame` maps real empty payloads to
    /// `None`/EOF, so `Some(empty)` never occurs organically and is an unambiguous
    /// marker; replaying it writes zero bytes to the client.
    ///
    /// Never parks, like [`Self::on_frame`]: the event loop calls this inline,
    /// and an awaited send on a full 256-slot pipe (a consumer that stopped
    /// draining) froze the whole loop. A full pipe resets the stream the same
    /// way `on_frame` does. An ack only means something for a stream THIS end
    /// opened, so an ack naming a sid we did not open (the peer's own sid, or
    /// one we accepted) is ignored: nothing is written and no stream changes.
    pub async fn on_open_ack(&self, sid: u32) {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.on_open_ack(sid)).await;
        }
        if !self.opened_here(sid) || self.accepted.lock().await.contains_key(&sid) {
            hooks::debug(&format!("l2: open-ack for sid {sid:#x} this end did not open, ignored"));
            return;
        }
        let tx = self.streams.lock().await.get(&sid).map(|s| s.tx.clone());
        let Some(tx) = tx else { return };
        match tx.try_send(Some(Bytes::new())) {
            Ok(()) => {}
            // Receiver gone: the stream is already torn down.
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                let _ = self
                    .transport
                    .send_control(&json!({
                        "type": "l2-close",
                        "sid": sid,
                        "err": "stream input flooded (consumer stalled)",
                    }))
                    .await;
                self.drop_stream(sid).await;
            }
        }
    }

    /// Was `sid` allocated by THIS end's [`Self::alloc_sid`]? Every sid this end
    /// opens carries its role bit (`0x4000_0000` iff the transport is the sid
    /// answerer), and the peer allocates with the opposite bit, so the bit
    /// names the opener without any per-open record.
    fn opened_here(&self, sid: u32) -> bool {
        is_l2_sid(sid) && !is_peer_sid(self.transport.as_ref(), sid)
    }

    /// May the peer open `sid` on this link? See [`is_peer_sid`].
    pub fn is_peer_sid(&self, sid: u32) -> bool {
        is_peer_sid(self.transport.as_ref(), sid)
    }

    /// Inbound l2-close. `err` set = RST/abort (drop, do NOT deliver clean EOF);
    /// no `err` = the peer is done, also a drop (its data direction already
    /// EOF'd via the empty frame). Either way: abort pumps, close the socket.
    pub async fn on_close(&self, sid: u32, close: Option<crate::refusal::Refused>) {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.on_close(sid, close)).await;
        }
        let err = close.as_ref().map(|c| c.reason.as_str());
        // Deliver any pending open waiter its answer: an l2-close is the peer
        // saying NO (authorization, ceiling, stream cap, acceptor off), and the
        // reason it carries must reach the caller as a denial, not as a mystery
        // timeout. #206: the acceptor sends `l2-close{err: ...}` on a refusal;
        // before this, the reason was dropped here and the initiator read a
        // generic channel-closed. A close WITHOUT an err is a different fact
        // (we never established the peer opened anything) and is delivered as
        // `ClosedWithoutAck` so the caller can say that instead of inventing a
        // cause.
        if let Some(tx) = self.open_ack_tx.lock().await.remove(&sid) {
            let outcome = match err {
                Some(_) => OpenOutcome::Refused(close.clone().expect("err came from close")),
                None => OpenOutcome::ClosedWithoutAck,
            };
            let _ = tx.send(outcome);
        } else if let Some(reason) = err {
            // Mid-session close: the open waiter is already consumed, so record
            // the reason where the caller (the pty IO loop) can read it. A revoked
            // peer loses a live session this way; the reason must surface as a
            // denial, never a clean exit.
            //
            // Why this needs no buffer: this insert happens BEFORE drop_stream,
            // and dropping the stream is what closes the pipe the consumer awaits,
            // so the write happens-before the close the reader keys on, in program
            // order. Do NOT "simplify" this by re-arming the open_ack_tx one-shot
            // here: a one-shot slot can be empty at the instant on_close fires, and
            // a denial delivered into that gap is silently lost. The always-present
            // map, written before the close, cannot lose it.
            self.close_err.lock().await.insert(sid, close.clone().expect("err came from close"));
        }
        self.drop_stream(sid).await;
    }

    /// Acceptor: open the control channel for the exec session on `sid`.
    pub async fn register_exec_ctl(&self, sid: u32) -> mpsc::Receiver<ExecCtl> {
        let (tx, rx) = mpsc::channel(16);
        self.exec_ctl.lock().await.insert(sid, tx);
        rx
    }

    /// Acceptor: open the output-credit watch for the exec session on `sid`
    /// (only for an initiator that announced a `window` in its open). The
    /// receiver sees the cumulative `(stdout, stderr)` frames the initiator
    /// has consumed; it closes when the stream is dropped.
    pub async fn register_exec_credit(&self, sid: u32) -> tokio::sync::watch::Receiver<(u64, u64)> {
        let (tx, rx) = tokio::sync::watch::channel((0u64, 0u64));
        self.exec_credit.lock().await.insert(sid, tx);
        rx
    }

    /// Acceptor: apply the consumed counts an `exec-credit` (or a heartbeat
    /// carrying them) reports for `sid`. Counts only move forward, so a
    /// reordered or repeated grant can never take credit back. Every call
    /// notifies, even with unchanged counts: a heartbeat is proof the
    /// initiator is still there, which is what a pump waiting on a slow
    /// reader needs to know. Returns whether a served exec holds `sid`.
    pub async fn on_exec_credit(&self, sid: u32, v: &Value) -> bool {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.on_exec_credit(sid, v)).await;
        }
        let out = v.get("out").and_then(Value::as_u64);
        let err = v.get("err").and_then(Value::as_u64);
        let map = self.exec_credit.lock().await;
        let Some(tx) = map.get(&sid) else { return false };
        tx.send_modify(|(o, e)| {
            if let Some(n) = out {
                *o = (*o).max(n);
            }
            if let Some(n) = err {
                *e = (*e).max(n);
            }
        });
        true
    }

    /// Acceptor: deliver an initiator's `exec-alive`/`exec-signal` to the
    /// session on `sid`. A frame for no live session is dropped, as is one
    /// that finds the session's small queue full (heartbeats are idempotent,
    /// and a signal is followed by the initiator's l2-close anyway). Returns
    /// whether a live session holds `sid`, so a heartbeat is answered only for
    /// a command that is still running here.
    pub async fn exec_control(&self, sid: u32, msg: ExecCtl) -> bool {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.exec_control(sid, msg)).await;
        }
        match self.exec_ctl.lock().await.get(&sid) {
            Some(tx) if !tx.is_closed() => {
                let _ = tx.try_send(msg);
                true
            }
            _ => false,
        }
    }

    /// INITIATOR: open the control channel for an exec THIS end is sending over
    /// a warm link. Registered BEFORE `exec-open` goes out, so an ack racing the
    /// send still finds a receiver. Dropped with the stream.
    pub async fn register_exec_initiator(&self, sid: u32) -> mpsc::Receiver<Value> {
        let (tx, rx) = mpsc::channel(16);
        self.exec_init.lock().await.insert(sid, tx);
        rx
    }

    /// INITIATOR: deliver one `exec-open-ack`/`exec-close` frame for `sid` to
    /// the warm exec waiting on it. Returns whether a waiter was listening; a
    /// frame for no live warm exec is dropped, never guessed at.
    pub async fn on_exec_initiator_frame(&self, sid: u32, v: Value) -> bool {
        if let Some(m) = self.holder(sid).await {
            return Box::pin(m.on_exec_initiator_frame(sid, v)).await;
        }
        match self.exec_init.lock().await.get(&sid) {
            Some(tx) if !tx.is_closed() => {
                let _ = tx.try_send(v);
                true
            }
            _ => false,
        }
    }

    /// INITIATOR: the link said `link-revoked` (which carries no sid). Every
    /// in-flight warm exec on THIS link is told, so it fails loudly instead of
    /// waiting for an exit status that will never come. Returns whether this
    /// frame is the link's FIRST refusal and is now recorded; a repeat keeps
    /// the first record and returns false (one cut, one answer).
    pub async fn on_link_revoked(&self, v: Value) -> bool {
        // Recorded first, so no exec can observe the link failing without it.
        let first = {
            let mut slot = self.revoked.lock().unwrap_or_else(|p| p.into_inner());
            let first = slot.is_none();
            if first {
                *slot = Some(v.clone());
            }
            first
        };
        let senders: Vec<_> = self.exec_init.lock().await.values().cloned().collect();
        for tx in senders {
            let _ = tx.try_send(v.clone());
        }
        let replaced: Vec<Arc<Mux>> = self.replaced.lock().unwrap_or_else(|p| p.into_inner()).clone();
        for m in replaced {
            Box::pin(m.on_link_revoked(v.clone())).await;
        }
        first
    }

    /// Claim `nonce` for one answer: true the first time it is seen on this
    /// link while under the cap, false for a repeat or past the cap.
    fn claim_ack_nonce(&self, nonce: &str) -> bool {
        let mut seen = self.acked_nonces.lock().unwrap_or_else(|p| p.into_inner());
        if seen.iter().any(|n| n == nonce) || seen.len() >= MAX_REVOKED_ACKS {
            return false;
        }
        seen.push(nonce.to_string());
        true
    }

    /// The refusal this link received, if any (see `revoked`).
    pub fn link_revoked(&self) -> Option<Value> {
        self.revoked.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Take the mid-session close reason for a stream, if one was recorded, so the
    /// caller can distinguish "the peer revoked us" from "the shell exited".
    pub async fn take_close_err(&self, sid: u32) -> Option<crate::refusal::Refused> {
        self.close_err.lock().await.remove(&sid)
    }

    /// Observe a recorded close reason without consuming it. The bridge
    /// watcher needs it as soon as it lands, before the trailing close send
    /// can stall; the one-shot client still takes it later.
    pub async fn peek_close_err(&self, sid: u32) -> Option<crate::refusal::Refused> {
        self.close_err.lock().await.get(&sid).cloned()
    }

    /// Data-channel died (or a send errored): tear down EVERY live stream so no
    /// pump hangs forever waiting on a peer that will never speak again.
    pub async fn shutdown_all(&self) {
        let replaced: Vec<Arc<Mux>> = std::mem::take(&mut *self.replaced.lock().unwrap_or_else(|p| p.into_inner()));
        for m in replaced {
            Box::pin(m.shutdown_all()).await;
        }
        self.resizers.lock().await.clear(); // H-1: no resizer outlives the mux
        self.open_ack_tx.lock().await.clear();
        self.exec_ctl.lock().await.clear();
        self.exec_init.lock().await.clear();
        self.exec_credit.lock().await.clear();
        // Do NOT clear `close_err`: a denial that raced the transport's death
        // must still be readable by the pump that is about to end. The map is
        // bounded by the streams drained here and sids are not reused. Nor
        // `revoked`, for the same reason: it is why the link is dying.
        let mut map = self.streams.lock().await;
        {
            let mut closed = self.closed_sids.lock().unwrap();
            for &sid in map.keys() {
                closed.insert(sid);
            }
        }
        for (_, s) in map.drain() {
            if let Some(h) = s.read_pump {
                h.abort();
            }
        }
    }
}

/// What `answer_link_revoked` did with one `link-revoked` frame. Logged by the
/// receive loop, so a failed gate can say which branch b took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedAnswer {
    /// Recorded (now or by an earlier frame) and answered on this many
    /// transports.
    Acked(usize),
    /// Recorded; the frame carried no nonce (an older peer), so no answer.
    NoNonce,
    /// No mux for the link: nothing was recorded, so nothing is answered.
    NoMux,
    /// Recorded, but there is no transport to answer on.
    NoTransport,
    /// Recorded; this nonce was already answered on this link, or the link
    /// reached its cap of answers.
    Repeat,
}

impl RevokedAnswer {
    pub fn describe(self) -> String {
        match self {
            RevokedAnswer::Acked(n) => format!("recorded, ack sent on {n} transport(s)"),
            RevokedAnswer::NoNonce => "recorded, no nonce so no ack".to_string(),
            RevokedAnswer::NoMux => "no session mux for that link, not recorded, no ack".to_string(),
            RevokedAnswer::NoTransport => "recorded, no transport to ack on".to_string(),
            RevokedAnswer::Repeat => "recorded, nonce already answered (or cap reached)".to_string(),
        }
    }
}

/// A `link-revoked` frame arrived on a link. Record it on the link's mux (the
/// first refusal is kept; a later one is still delivered to every exec) and
/// then answer the frame's OWN nonce with `link-revoked-ack` on each of
/// `transports`: the one that carried the frame first, then the link's
/// current one if that differs, so the answer goes back the way the frame
/// came even when the two ends disagree about which path is primary. Every
/// distinct nonce is answered once (two links of one peer cut together each
/// get their own answer), capped per link so a peer repeating the frame
/// cannot multiply the tasks. No mux means nothing was recorded, so nothing is
/// answered; no nonce (an older peer) asks for no answer. Sends run on tasks
/// under a bound, so a peer that stopped reading cannot park the caller.
///
/// The ack is a diagnostic for the cutting side, never a delivery verdict:
/// its absence proves nothing about what this side processed.
pub async fn answer_link_revoked(
    mux: Option<&Arc<Mux>>,
    transports: Vec<Arc<dyn Transport>>,
    v: &Value,
) -> RevokedAnswer {
    let path_only = crate::conn::PathRefusal::from_frame(v).is_some();
    if !path_only {
        let Some(mux) = mux else { return RevokedAnswer::NoMux };
        let _first = mux.on_link_revoked(v.clone()).await;
    }
    let Some(nonce) = v["nonce"].as_str() else {
        return RevokedAnswer::NoNonce;
    };
    if transports.is_empty() {
        return RevokedAnswer::NoTransport;
    }
    if mux.is_some_and(|mux| !mux.claim_ack_nonce(nonce)) {
        return RevokedAnswer::Repeat;
    }
    let ack = json!({ "type": "link-revoked-ack", "nonce": nonce });
    let n = transports.len();
    for t in transports {
        let ack = ack.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(LINK_REVOKED_ACK_SEND, t.send_control(&ack)).await;
        });
    }
    RevokedAnswer::Acked(n)
}

/// Distinct nonces one link answers at most. A real cut sends one frame per
/// link; a few allow for duplicates of the same peer cut together.
///
/// Known residual: the cap is per mux and counts claimed nonces, so a peer
/// that sends 8 nonce-bearing frames first can suppress the ack for a later,
/// genuine one. That only costs the cutting side its diagnostic (it then logs
/// the refusal as unconfirmed and closes at its budget): the ack authorizes
/// nothing, and the refusal itself is still recorded and delivered here.
const MAX_REVOKED_ACKS: usize = 8;

/// Bound on writing one `link-revoked-ack`.
const LINK_REVOKED_ACK_SEND: Duration = Duration::from_secs(5);

/// Warm execs this process is running as the initiator. While any is live the
/// receive loop ticks fast, so a refusal read on a link whose events wait for
/// a loop turn reaches the exec (and is acknowledged) promptly.
#[cfg(not(feature = "sim"))]
static WARM_EXECS_LIVE: AtomicU32 = AtomicU32::new(0);

// Under `sim` a world is one thread (its current-thread runtime), and test
// worlds run side by side in one process: the count is per world, so one
// world's warm send does not change how fast another world's loops tick.
#[cfg(feature = "sim")]
thread_local! {
    static WARM_EXECS_LIVE: AtomicU32 = const { AtomicU32::new(0) };
}

fn warm_execs_live<R>(f: impl FnOnce(&AtomicU32) -> R) -> R {
    #[cfg(not(feature = "sim"))]
    {
        f(&WARM_EXECS_LIVE)
    }
    #[cfg(feature = "sim")]
    {
        WARM_EXECS_LIVE.with(f)
    }
}

/// Whether this process has a warm exec in flight (see [`WarmExecLive`]).
pub fn warm_exec_live() -> bool {
    warm_execs_live(|n| n.load(Ordering::Relaxed) > 0)
}

/// Counts one in-flight warm exec for its lifetime.
pub struct WarmExecLive(());

impl WarmExecLive {
    pub fn enter() -> Self {
        warm_execs_live(|n| n.fetch_add(1, Ordering::Relaxed));
        WarmExecLive(())
    }
}

impl Drop for WarmExecLive {
    fn drop(&mut self) {
        warm_execs_live(|n| n.fetch_sub(1, Ordering::Relaxed));
    }
}

// ----------------------------------------------------------- stream plumbing --

/// Pump local TCP reads -> data-channel frames. On local EOF, send a 4-byte
/// empty frame (clean half-close / FIN). `send_frame` carries the per-link
/// aggregate backpressure, so a slow peer naturally stalls us here. Returns the
/// kind of ending so the caller can pick FIN vs. RST in the trailing l2-close.
///
/// TODO(credits): single-stream only relies on send_frame's per-link
/// backpressure. With >1 concurrent heavy stream this needs a per-stream credit
/// window (design §4) or one slow stream head-of-line-blocks the others.
async fn socket_to_dc<R: AsyncRead + Unpin>(
    transport: Arc<dyn Transport>,
    sid: u32,
    mut rd: R,
) -> Result<()> {
    let cap = transport.max_payload();
    let mut buf = vec![0u8; cap];
    loop {
        let n = rd.read(&mut buf).await?;
        if n == 0 {
            transport.send_frame(sid, 0, &[]).await?; // local FIN -> empty frame
            return Ok(());
        }
        transport.send_frame(sid, 0, &buf[..n]).await?;
    }
}

/// Pump data-channel frames -> local TCP writes. `None` = peer FIN: shutdown the
/// write half so the local app sees a clean EOF, then end. A dropped pipe
/// (channel closed without a `None`) = abort: shutdown anyway and end.
async fn dc_to_socket<W: AsyncWrite + Unpin>(
    mut rx: mpsc::Receiver<PipeItem>,
    mut wr: W,
    first: Option<PipeItem>,
) -> Result<()> {
    // A warm-reuse verify already pulled the FIRST inbound frame off the wire to
    // confirm the link is live; replay it here so no peer bytes are lost.
    if let Some(item) = first {
        match item {
            Some(bytes) => wr.write_all(&bytes).await?,
            None => {
                let _ = wr.shutdown().await;
                return Ok(());
            }
        }
    }
    while let Some(item) = rx.recv().await {
        match item {
            Some(bytes) => wr.write_all(&bytes).await?,
            None => {
                let _ = wr.shutdown().await; // clean half-close to local app
                return Ok(());
            }
        }
    }
    let _ = wr.shutdown().await; // pipe dropped (teardown/abort)
    Ok(())
}

/// The access question a served stream was admitted on, asked again while it
/// lives.
#[derive(Clone)]
pub struct StreamRecheck {
    pub cache: crate::access_store::SharedAccessStore,
    pub ask: tunlion_access::Ask,
    /// The stream's kind in a refusal (`forward`, `mount`, `sync`).
    pub what: &'static str,
}

impl StreamRecheck {
    /// The close reason when the engine no longer allows this stream. A busy
    /// store is no answer: the stream stays, and the next recheck asks again
    /// (`decide_for_recheck`).
    pub fn withdrawn(&self, host: &dyn HostServices, idev: Option<[u8; 32]>) -> Option<crate::refusal::Refusal> {
        let v = crate::access_gate::decide_for_recheck(host, &self.cache, idev, &self.ask)?;
        (!v.allowed).then(|| crate::refusal::Refusal::from_verdict(v, self.what, None))
    }

    /// [`withdrawn`](Self::withdrawn), asked on a blocking thread: a recheck
    /// waits for the access store (up to `DECISION_WAIT` while another
    /// process holds it), and that wait must not hold an async worker. A
    /// recheck that cannot run is no answer, like a busy store.
    pub async fn withdrawn_off_thread(&self, host: Arc<dyn HostServices>, idev: Option<[u8; 32]>) -> Option<crate::refusal::Refusal> {
        let me = self.clone();
        crate::sim_rt::run_blocking(move || me.withdrawn(host.as_ref(), idev)).await.ok().flatten()
    }
}

/// Aborts the tasks it holds when dropped, including during an unwind. A pump
/// task owned only by a `JoinHandle` is DETACHED when the handle drops, so a
/// panic in the loop that rechecks a stream would leave its pumps carrying
/// bytes with no recheck at all. Holding them here ends them instead. Aborting
/// a task that already finished is a no-op.
pub(crate) struct AbortOnDrop(pub(crate) Vec<tokio::task::AbortHandle>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// Wire a connected socket to stream `sid` whose inbound pipe (`rx`) is already
/// registered. Spawns the write pump, stores the read pump's abort handle so
/// teardown can wake it, and runs the read pump to completion. On exit, drops
/// the stream and (optionally) sends a trailing l2-close (FIN or, on read error,
/// RST with `err`).
pub async fn serve_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mux: Arc<Mux>,
    sid: u32,
    sock: S,
    rx: mpsc::Receiver<PipeItem>,
    send_close: bool,
    first: Option<PipeItem>,
    // The peer's device key, for the acceptor's live-stream revocation re-check.
    // `None` for the warm/initiator bridges, which do not gate the peer's
    // liveness.
    idev: Option<[u8; 32]>,
    // The access question this stream was admitted on, re-asked on every
    // revocation tick: a stream ends when the engine no longer allows it.
    recheck: Option<StreamRecheck>,
) {
    let end = serve_stream_until_close(mux.clone(), sid, sock, rx, first, idev, recheck).await;
    if send_close {
        if let Some(close) = end.close {
            let _ = mux.transport.send_control(&close).await;
        }
    }
}

/// How a bridged stream ended, before its trailing close is sent.
pub struct StreamEnd {
    /// The `l2-close` this side owes the peer, if any (`None`: teardown owns
    /// the close, so none must be sent twice).
    pub close: Option<Value>,
    /// True when this bridge ended the stream (its local socket ended, or a
    /// revocation), false when the PEER closed it first (or teardown did). A
    /// caller that must say something before the close (the warm PTY bridge's
    /// hangup) needs to know which.
    pub ended_here: bool,
}

/// [`serve_stream`] without the trailing close: returns it instead, so a caller
/// can send something first.
pub async fn serve_stream_until_close<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mux: Arc<Mux>,
    sid: u32,
    sock: S,
    rx: mpsc::Receiver<PipeItem>,
    first: Option<PipeItem>,
    idev: Option<[u8; 32]>,
    // See [`serve_stream`]: the access question re-asked every revocation tick.
    recheck: Option<StreamRecheck>,
) -> StreamEnd {
    // Caller sets TCP_NODELAY where applicable (a unix socket has none); split
    // generically so the same plumbing serves a TcpStream OR a local control stream
    // (the warm-link reuse path bridges a unix socket to an L2 stream).
    let (rd, wr) = tokio::io::split(sock);
    // `first`: a warm-reuse verify already pulled the first inbound frame off the
    // wire to PROVE the link is live before the client was committed; replay it
    // here so no peer bytes are lost.
    let mut writer = tokio::spawn(dc_to_socket(rx, wr, first));
    let reader_task = tokio::spawn(socket_to_dc(mux.transport.clone(), sid, rd));
    // Every exit below has already finished or aborted both pumps; this guard
    // covers the exit that has not: an unwind out of the recheck.
    let _pumps = AbortOnDrop(vec![writer.abort_handle(), reader_task.abort_handle()]);
    mux.set_read_pump(sid, reader_task.abort_handle()).await;
    let mut reader = Some(reader_task);

    // Half-close semantics: reader-done (client stdin-EOF) is NON-TERMINAL.
    // The reader finishing means the client closed its write-half (stdin-EOF /
    // socket write-half closed). On a Unix socket, closing the write-half sends
    // EOF to the reader (socket_to_dc sees it and sends FIN to daemon transport),
    // but the read-half stays open. The daemon keeps the pty open until the
    // command exits, then dc_to_socket finishes and the socket closes.
    //
    // Writer-done (dc_to_socket done = remote command exited / pty output pipe
    // closed) IS terminal: this is when the command has finished and all output
    // has been delivered. Only then do we send l2-close and tear down.
    //
    // Ticker+transport-dead is also terminal: a dead peer must not hang the
    // bridge. The 2s poll tears down in ~2s (kept short so a dead peer doesn't
    // leave the warm pty hung).
    //
    // read_result: Some = reader finished (Ok=FIN sent); None = we tore down
    // because the peer/link ended (writer-done or transport-dead).
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.tick().await; // consume the immediate tick
    let mut reader_done = false;
    let mut read_result = None;
    // #235-shape: a dedicated recheck ticker at the shared interval, so the
    // revoke bound is not floored by the 2s liveness tick. The tick IS the
    // cadence; the verdict is re-asked directly.
    let mut revoke_ticker = tokio::time::interval(mux.host.revoke_recheck_interval());
    revoke_ticker.tick().await; // consume the immediate first tick
    // A served stream counts until it ends, so turning lockdown on can wait
    // for it; its recheck also wakes at once when lockdown begins.
    let mut served = recheck.as_ref().map(|_| crate::access_gate::ServedSession::begin());
    let mut revoked_reason: Option<crate::liveness::SessionEnd> = None;
    loop {
        tokio::select! {
            r = async { reader.as_mut().unwrap().await }, if !reader_done => {
                // Client-side finished: record result, disarm the arm, but DO
                // NOT break. The writer (dc_to_socket) is still waiting for the
                // remote command to exit. l2-close is sent only after the writer
                // finishes (command exit), not here.
                read_result = Some(r);
                reader = None;   // disarm - must not re-poll a resolved future
                reader_done = true;
            }
            _ = &mut writer => {
                // Terminal: remote command exited / pty output pipe closed.
                // All output delivered; safe to tear down.
                if let Some(r) = reader.take() { r.abort(); }
                read_result = None;
                break;
            }
            _ = ticker.tick() => {
                if !writable(&mux.transport) {
                    // Terminal: transport dead. Abort both directions.
                    if let Some(r) = reader.take() { r.abort(); }
                    writer.abort();
                    read_result = None;
                    break;
                }
            }
            _ = async {
                match served.as_mut() {
                    Some(s) => s.tick_or_lockdown(&mut revoke_ticker).await,
                    None => {
                        revoke_ticker.tick().await;
                    }
                }
            } => {
                // Re-ask the gate. A revoked peer loses the live forward; the
                // denial is a close-with-reason so the client's connection breaks
                // instead of hanging.
                // Revocation AND the delegated deadline: a forward opened while
                // an invitation was live is cut when it ends, exactly as a
                // revocation cuts it (it used to check revocation only, so a
                // stream opened before expiry ran on indefinitely).
                // The record's half (revoked, expired, forgotten, lapsed) and
                // the engine's half (an ssh session rides a shell-class grant
                // `tunlion revoke <device> shell` ends), one composed answer.
                let withdrawn = match recheck.as_ref() {
                    Some(r) => r.withdrawn_off_thread(mux.host.clone(), idev).await,
                    None => None,
                };
                if let Some(end) = crate::liveness::session_end(mux.host.as_ref(), idev.as_ref(), withdrawn) {
                    hooks::critical(&crate::liveness::stream_cut_line(end.cut.as_ref().map(|c| c.cause), &end.reason));
                    revoked_reason = Some(end);
                    if let Some(r) = reader.take() { r.abort(); }
                    writer.abort();
                    read_result = None;
                    break;
                }
            }
        }
    }
    // The stream may already be gone (teardown, or the peer's close). Remove
    // if still present: whether it was is who ended it.
    let ended_here = mux.streams.lock().await.remove(&sid).is_some();
    let close = if let Some(end) = revoked_reason {
        Some(end.close_frame(sid))
    } else {
        match read_result {
            Some(Ok(Ok(()))) => Some(json!({ "type": "l2-close", "sid": sid })), // clean FIN
            Some(Ok(Err(e))) => Some(json!({ "type": "l2-close", "sid": sid, "err": e.to_string() })),
            Some(Err(_aborted)) => None, // teardown owns the close; don't double-send
            // Peer FIN or link death: ack a close so the peer reaps its half (a
            // no-op if the transport is already gone).
            None => Some(json!({ "type": "l2-close", "sid": sid })),
        }
    };
    StreamEnd { close, ended_here }
}

// ------------------------------------------------------------- ACCEPTOR side --

/// Decision for an inbound `l2-open`, made synchronously in the event loop
/// BEFORE any await, so the pipe is registered before a data frame for this sid
/// can be processed (closes the early-frame-drop race, design §3.4).
pub enum OpenVerdict {
    /// Accepted: dial this localhost target and relay. Carries the pre-registered
    /// inbound pipe.
    Accept {
        sid: u32,
        host: String,
        port: u16,
        rx: mpsc::Receiver<PipeItem>,
    },
    /// Refused: send l2-close{err} and forget it.
    Deny { sid: u32, err: &'static str },
    /// Not an l2-open / malformed, ignore.
    Ignore,
}

impl Mux {
    /// Handle an inbound L2 *control* message on the acceptor side. `trusted` is
    /// the proof-verified capability flag for this link (the placeholder gate).
    /// Registers the pipe synchronously for an accepted open, then returns the
    /// verdict for the caller to act on (the dial is async and must NOT block the
    /// event loop). Returns `Ignore` for non-l2 control.
    /// `allow_nonloopback`: the caller (main.rs, where the peer's device name is
    /// known) decided this specific non-loopback target is permitted by the
    /// operator's opt-in `l2-allow.json` allowlist. Loopback is always allowed; a
    /// non-loopback host is refused UNLESS this is set, keeping the SSRF default.
    pub async fn accept_control(
        &self,
        v: &Value,
        allow_nonloopback: bool,
    ) -> OpenVerdict {
        // With `forward-server` off, the `l2-open` arm is compiled out and this
        // input is unused; keep the signature stable and silence the lint.
        #[cfg(not(feature = "forward-server"))]
        let _ = allow_nonloopback;
        match v["type"].as_str() {
            #[cfg(feature = "forward-server")]
            Some("l2-open") => {
                // Reject a missing OR out-of-range sid (wire_sid never truncates)
                // rather than defaulting/wrapping into a forged is_l2_sid value.
                let Some(sid) = wire_sid(v) else {
                    return OpenVerdict::Ignore;
                };
                if !is_l2_sid(sid) {
                    return OpenVerdict::Ignore; // not in the high half, not ours
                }
                note_inbound_sid(self.transport.as_ref(), sid, "l2-open");
                // Idempotency: a duplicate open for a live sid is ignored.
                {
                    let mut acc = self.accepted.lock().await;
                    if acc.contains_key(&sid) {
                        return OpenVerdict::Ignore;
                    }
                    acc.insert(sid, ());
                }
                // Who may open was decided by the access engine before this
                // (`l2::forward::admit_forward_open`); the mux only applies the
                // target, port and capacity rules.
                let host = v["host"].as_str().unwrap_or("127.0.0.1").to_string();
                let port = v["rport"]
                    .as_u64()
                    .or_else(|| v["port"].as_u64())
                    .unwrap_or(0) as u16;
                if port == 0 {
                    return OpenVerdict::Deny {
                        sid,
                        err: "bad port",
                    };
                }
                // ---- SSRF defense: localhost-only by default ----
                // Stricter than is_private_addr (which ALLOWS LAN/RFC1918): the
                // dial target must resolve to loopback. A non-loopback host is
                // refused UNLESS the caller's opt-in per-device allowlist
                // (l2-allow.json) authorized this exact target (`allow_nonloopback`).
                if !host_is_loopback(&host) && !allow_nonloopback {
                    return OpenVerdict::Deny {
                        sid,
                        err: "non-loopback denied (not in l2-allow.json)",
                    };
                }
                // H-1 (DoS): cap concurrent streams per link. A flaky/hostile
                // paired device can otherwise flood `l2-open` and exhaust
                // sockets/threads. We drop the `accepted` marker so the same sid
                // can be retried once others free up.
                if self.at_stream_cap().await {
                    self.accepted.lock().await.remove(&sid);
                    return OpenVerdict::Deny {
                        sid,
                        err: "too many streams",
                    };
                }
                // Collision-safe register: if the peer named a sid already live
                // on this link (its own forward/pty/mount), REFUSE rather than
                // overwrite. Drop the `accepted` marker so the sid isn't wedged.
                let Some(rx) = self.register(sid).await else {
                    self.accepted.lock().await.remove(&sid);
                    return OpenVerdict::Deny {
                        sid,
                        err: SID_IN_USE,
                    };
                };
                OpenVerdict::Accept {
                    sid,
                    host,
                    port,
                    rx,
                }
            }
            // Without `forward-server` there is no inbound dial implementation
            // compiled, so an open is refused by name: never registered on the
            // mux, never dialled. `l2-close` stays common because a node that
            // serves no inbound opens still OPENS outbound ones, and the peer's
            // answer to those must not be discarded.
            #[cfg(not(feature = "forward-server"))]
            Some("l2-open") => match wire_sid(v) {
                Some(sid) if is_l2_sid(sid) => OpenVerdict::Deny {
                    sid,
                    err: FORWARD_SERVER_UNAVAILABLE,
                },
                _ => OpenVerdict::Ignore,
            },
            Some("l2-close") => {
                // wire_sid (not `as u32`): a wrapped/oversized close sid must not
                // be truncated into a live sid and tear down the wrong stream.
                if let Some(sid) = wire_sid(v) {
                    self.on_close(sid, crate::refusal::Refused::from_close(v)).await;
                }
                OpenVerdict::Ignore
            }
            _ => OpenVerdict::Ignore,
        }
    }

    /// Acceptor: dial the localhost target for an accepted open and relay. Sends
    /// l2-open-ack on success, l2-close{err} on dial failure. Runs as its own
    /// task (the event loop spawns it) so the dial never blocks routing.
    ///
    /// The dial itself is the host's: a peer asked for a local socket, and only
    /// the host may open one. Its inert default refuses, so a library consumer
    /// that installs no host cannot be tricked into dialling by a peer. The
    /// loopback check and the operator allowlist already ran in
    /// `accept_control`.
    pub async fn dial_and_serve(
        self: Arc<Self>,
        sid: u32,
        host: String,
        port: u16,
        rx: mpsc::Receiver<PipeItem>,
        idev: Option<[u8; 32]>,
        recheck: Option<StreamRecheck>,
    ) {
        // The dial itself is the host's: a peer asked for a local socket, and
        // only the host may open one. With `forward-server` off, no dial
        // implementation is compiled anywhere; the open is answered with an
        // explicit named refusal instead of an ack, so the peer never hangs.
        #[cfg(feature = "forward-server")]
        let dialed = self.host.connect_local_stream(host.as_str(), port).await;
        #[cfg(not(feature = "forward-server"))]
        let dialed: std::io::Result<tokio::net::TcpStream> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            FORWARD_SERVER_UNAVAILABLE,
        ));
        #[cfg(not(feature = "forward-server"))]
        let _ = (&host, &port);
        match dialed {
            Ok(sock) => {
                let _ = sock.set_nodelay(true);
                // l2-open-ack is mandatory (design §3.4/O2): it tells the
                // initiator the stream is live. credit-in-ack is the follow-up
                // (TODO(credits)); 0 here means "no per-stream window yet".
                let _ = self
                    .transport
                    .send_control(&json!({ "type": "l2-open-ack", "sid": sid, "credit": 0 }))
                    .await;
                serve_stream(self.clone(), sid, sock, rx, true, None, idev, recheck).await;
                self.accepted.lock().await.remove(&sid);
            }
            Err(e) => {
                self.drop_stream(sid).await;
                self.accepted.lock().await.remove(&sid);
                let _ = self
                    .transport
                    .send_control(&json!({ "type": "l2-close", "sid": sid, "err": e.to_string() }))
                    .await;
            }
        }
    }
}

/// True if `host` is a loopback address/name. We accept the literal "localhost"
/// and any address that parses to a loopback IP. (DNS for arbitrary names is
/// deliberately NOT performed here, the default contract is localhost-only and
/// a name that isn't "localhost" is treated as non-loopback.)
fn host_is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// The signals a served remote command can be sent as a whole tree.
///
/// Moved with `Mux`, whose `exec_ctl` channel carries it. The wire names are
/// frozen: `HUP`/`INT`/`TERM`/`KILL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeSignal {
    /// The terminal went away (the initiator is gone).
    Hangup,
    /// The initiator's user pressed Ctrl-C.
    Interrupt,
    /// Asked to stop.
    Terminate,
    /// Ended now; cannot be caught.
    Kill,
}

impl TreeSignal {
    /// The wire name (`exec-signal`'s `signal`), shared by both ends.
    pub fn wire(self) -> &'static str {
        match self {
            TreeSignal::Hangup => "HUP",
            TreeSignal::Interrupt => "INT",
            TreeSignal::Terminate => "TERM",
            TreeSignal::Kill => "KILL",
        }
    }

    pub fn from_wire(s: &str) -> Option<TreeSignal> {
        Some(match s {
            "HUP" => TreeSignal::Hangup,
            "INT" => TreeSignal::Interrupt,
            "TERM" => TreeSignal::Terminate,
            "KILL" => TreeSignal::Kill,
            _ => return None,
        })
    }
}

/// Initiator -> acceptor control for one served exec, routed by sid through
/// the peer's own mux (`Mux::exec_control`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecCtl {
    /// `exec-alive`: the initiator is still there.
    Alive,
    /// `exec-signal`: deliver this signal to the remote tree.
    Signal(TreeSignal),
}

impl ExecCtl {
    /// Parse `{type:"exec-alive"}` or `{type:"exec-signal", signal:"INT"}`.
    /// An unknown signal name is ignored rather than guessed at.
    pub fn from_frame(v: &Value) -> Option<ExecCtl> {
        match v.get("type")?.as_str()? {
            "exec-alive" => Some(ExecCtl::Alive),
            "exec-signal" => TreeSignal::from_wire(v.get("signal")?.as_str()?).map(ExecCtl::Signal),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::NoHost;

    /// A panic in the loop that holds the pumps ends them; it does not leave
    /// them running detached (SF5).
    #[tokio::test]
    async fn an_unwind_aborts_the_pumps_it_holds() {
        let pump = tokio::spawn(std::future::pending::<()>());
        let held = pump.abort_handle();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _pumps = AbortOnDrop(vec![held]);
            panic!("recheck panicked");
        }));
        assert!(unwound.is_err());
        let joined = pump.await.expect_err("the pump must not outlive the unwind");
        assert!(joined.is_cancelled(), "{joined:?}");
    }
    use async_trait::async_trait;
    use std::sync::Mutex as StdMutex;

    /// Minimal in-memory Transport: records control messages, discards frames.
    struct MockTransport {
        controls: StdMutex<Vec<Value>>,
        alive: bool,
        answerer: bool,
        fail_send: bool,
    }
    impl MockTransport {
        fn new() -> Arc<Self> {
            Self::new_with_alive(true)
        }
        fn new_with_alive(alive: bool) -> Arc<Self> {
            Arc::new(MockTransport {
                controls: StdMutex::new(Vec::new()),
                alive,
                answerer: false,
                fail_send: false,
            })
        }
        /// A live link whose control sends fail (the open never leaves).
        fn new_failing_send() -> Arc<Self> {
            Arc::new(MockTransport {
                controls: StdMutex::new(Vec::new()),
                alive: true,
                answerer: false,
                fail_send: true,
            })
        }
        /// A live link on which THIS end is the sid answerer (allocates with
        /// the `0x4000_0000` bit).
        fn new_answerer() -> Arc<Self> {
            Arc::new(MockTransport {
                controls: StdMutex::new(Vec::new()),
                alive: true,
                answerer: true,
                fail_send: false,
            })
        }
    }
    #[async_trait]
    impl Transport for MockTransport {
        async fn send_control(&self, msg: &Value) -> Result<()> {
            if self.fail_send {
                anyhow::bail!("send failed");
            }
            self.controls.lock().unwrap().push(msg.clone());
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn flush(&self) -> Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn is_dead(&self) -> bool {
            !self.alive
        }
        fn is_alive(&self) -> bool {
            self.alive
        }
        fn sid_answerer(&self) -> bool {
            self.answerer
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    fn open_msg(sid: u32) -> Value {
        json!({ "type": "l2-open", "sid": sid, "host": "127.0.0.1", "rport": 9 })
    }

    /// The peer's PTY sids live in the OTHER half of the sid space and must not
    /// retire this end's sids. Before the watermark was kept per half, the
    /// answerer's first PTY (`0xC000_0000`) fenced every sid the non-answerer
    /// could allocate, so that end could open no new stream on the link (the
    /// durability soak's fleet failure: "l2 open: sid 0x80000001 already in
    /// use", then a healthy link carrying two shells was dropped as a zombie).
    #[tokio::test]
    async fn peer_pty_in_other_half_does_not_retire_our_sids() {
        // This end is NOT the answerer: it allocates 0x8000_000x.
        let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
        let ours = mux.alloc_sid();
        assert_eq!(ours, 0x8000_0000);
        let _our_pty = mux
            .register_pty_stream(ours, "ours".into())
            .await
            .expect("our PTY");
        // The answerer peer opens its PTY at 0xC000_0000.
        let _peer_pty = mux
            .register_pty_stream(0xC000_0000, "peer".into())
            .await
            .expect("peer PTY");
        let next = mux.alloc_sid();
        assert_eq!(next, 0x8000_0001);
        assert!(!mux.pty_sid_retired(next));
        assert!(
            mux.register(next).await.is_some(),
            "a fresh sid from our own half must open while the peer holds a PTY"
        );
        // Symmetric: the answerer end is not fenced by the non-answerer's PTY.
        let ans = Mux::new(MockTransport::new_answerer(), Arc::new(NoHost));
        let _peer = ans
            .register_pty_stream(0x8000_0007, "peer".into())
            .await
            .expect("peer PTY");
        let sid = ans.alloc_sid();
        assert_eq!(sid, 0xC000_0000);
        assert!(ans.register(sid).await.is_some());
    }

    /// The reuse fence still holds for the peer's PTY sids: a retired one,
    /// and any lower sid of the peer's half, cannot start a new stream, and
    /// the fence never reaches into this end's half.
    #[tokio::test]
    async fn retired_peer_sid_is_still_refused() {
        let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
        let peer = L2_SID_BASE | SID_ANSWERER_BIT | 5;
        let _q = mux.register_pty_stream(peer, "b".into()).await.expect("pty");
        mux.drop_pty(peer).await;
        assert!(mux.pty_sid_retired(peer));
        assert!(
            mux.register_pty_stream(peer, "c".into()).await.is_none(),
            "the peer's retired sid stays retired"
        );
        assert!(mux.register(peer).await.is_none(), "another stream kind may not reuse it");
        assert!(mux.register(L2_SID_BASE | SID_ANSWERER_BIT | 3).await.is_none(), "lower sid reused");
        assert!(mux.register(L2_SID_BASE | SID_ANSWERER_BIT | 6).await.is_some());
        // The peer's watermark does not leak into our half.
        assert!(!mux.pty_sid_retired(L2_SID_BASE | 1));
        assert!(mux.register(mux.alloc_sid()).await.is_some());
    }

    /// A peer that opens a PTY with a sid in OUR half (a mis-roled link, or a
    /// misbehaving peer: 0xBFFF_FFFF while we are the non-answerer) is
    /// accepted, but it cannot poison our allocator: the watermark does not
    /// move and our next allocation still opens, during and after it.
    #[tokio::test]
    async fn an_inbound_sid_in_our_half_never_fences_our_allocations() {
        let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
        let poison = 0xBFFF_FFFF;
        let _p = mux
            .register_pty_stream(poison, "peer".into())
            .await
            .expect("accepted, as before");
        assert!(!mux.pty_sid_retired(L2_SID_BASE));
        let next = mux.alloc_sid();
        assert!(mux.register(next).await.is_some(), "our next allocation opens");
        mux.drop_pty(poison).await;
        assert!(!mux.pty_sid_retired(poison - 1));
        let next = mux.alloc_sid();
        assert!(mux.register(next).await.is_some(), "and still does once it ends");
    }

    /// A sid this end cannot register is a LOCAL refusal: nothing goes on the
    /// wire and the verdict is `Unavailable`, never `Dead` (which makes the
    /// daemon drop a link that may carry live shells).
    #[tokio::test]
    async fn local_sid_refusal_is_unavailable_not_dead() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        // Occupy the sid alloc_sid will hand out next.
        let _held = mux.register(L2_SID_BASE).await.expect("held");
        let verdict = crate::l2::open_stream_verified_reason(
            &mux,
            22,
            Duration::from_millis(50),
        )
        .await;
        assert!(
            matches!(verdict, crate::l2::WarmOpen::Unavailable(_)),
            "a local refusal must not read as a dead link"
        );
        assert!(crate::daemon_ctl::warm_open_keeps_link(&verdict), "the daemon keeps the link");
        assert!(
            t.controls.lock().unwrap().is_empty(),
            "nothing may be sent for a stream this end could not register"
        );
        assert!(mux.has_stream(L2_SID_BASE).await, "the holder is untouched");

        {
            let _held = mux.register(L2_SID_BASE | 2).await.expect("held");
            // alloc_sid is at 1 now; take it so the pty open draws 2.
            assert_eq!(mux.alloc_sid(), L2_SID_BASE | 1);
            let verdict = crate::l2::open_pty_stream_verified(
                &mux,
                "s",
                80,
                24,
                "xterm",
                "",
                None,
                None,
                None,
                Duration::from_millis(50),
            )
            .await;
            assert!(matches!(verdict, crate::l2::WarmPtyVerdict::Unavailable(_)));
            assert!(crate::daemon_ctl::warm_pty_keeps_link(&verdict));
            assert!(t.controls.lock().unwrap().is_empty());
        }

        // The incident's path (the answerer's PTY in the other half) and the
        // poisoning path (a peer PTY in our half) no longer refuse at all.
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let _peer = mux.register_pty_stream(0xC000_0000, "peer".into()).await.expect("pty");
        let _poison = mux.register_pty_stream(0xBFFF_FFFF, "poison".into()).await.expect("pty");
        let (sid, _rx) = crate::l2::open_stream(&mux, 22).await.expect("opens");
        assert_eq!(sid, L2_SID_BASE);
    }

    /// A peer's "sid in use" close is crossed-open bookkeeping, not its answer
    /// about the target: the warm open reads it as `Unavailable` (the link is
    /// kept and the client falls back). Any other close reason stays a
    /// definitive refusal.
    #[tokio::test]
    async fn a_peer_sid_in_use_close_falls_back_instead_of_refusing() {
        async fn open_answered_with(reason: &'static str) -> crate::l2::WarmOpen {
            let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
            let m = mux.clone();
            tokio::spawn(async move {
                // The open allocates L2_SID_BASE first; answer it with `reason`.
                while !m.has_stream(L2_SID_BASE).await {
                    tokio::task::yield_now().await;
                }
                m.on_close(L2_SID_BASE, Some(crate::refusal::Refused::plain(reason))).await;
            });
            crate::l2::open_stream_verified_reason(&mux, 22, Duration::from_secs(5)).await
        }
        let v = open_answered_with(SID_IN_USE).await;
        assert!(matches!(v, crate::l2::WarmOpen::Unavailable(_)), "falls back");
        assert!(crate::daemon_ctl::warm_open_keeps_link(&v));
        let v = open_answered_with("connection refused").await;
        assert!(matches!(v, crate::l2::WarmOpen::Refused(ref r) if r.reason == "connection refused"));

        {
            async fn pty_answered_with(reason: &'static str) -> crate::l2::WarmPtyVerdict {
                let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
                let m = mux.clone();
                tokio::spawn(async move {
                    while !m.has_stream(L2_SID_BASE).await {
                        tokio::task::yield_now().await;
                    }
                    m.on_close(L2_SID_BASE, Some(crate::refusal::Refused::plain(reason))).await;
                });
                crate::l2::open_pty_stream_verified(
                    &mux, "s", 80, 24, "xterm", "", None, None, None, Duration::from_secs(5),
                )
                .await
            }
            let v = pty_answered_with(SID_IN_USE).await;
            assert!(matches!(v, crate::l2::WarmPtyVerdict::Unavailable(_)), "falls back");
            assert!(crate::daemon_ctl::warm_pty_keeps_link(&v));
            let v = pty_answered_with("shell not allowed").await;
            assert!(matches!(v, crate::l2::WarmPtyVerdict::Refused(_)));
        }
    }

    /// The daemon drops a warm link only when it failed to deliver. A refusal
    /// (the peer answered) and a local sid refusal both keep it.
    #[tokio::test]
    async fn daemon_drops_the_warm_link_only_when_it_is_dead() {
        use crate::daemon_ctl::warm_open_keeps_link;
        use crate::l2::WarmOpen;
        assert!(warm_open_keeps_link(&WarmOpen::Refused(crate::refusal::Refused::plain("no"))));
        assert!(warm_open_keeps_link(&WarmOpen::Unavailable("sid".into())));
        assert!(!warm_open_keeps_link(&WarmOpen::Dead(anyhow::anyhow!("zombie"))));
        {
            use crate::daemon_ctl::warm_pty_keeps_link;
            use crate::l2::WarmPtyVerdict;
            assert!(warm_pty_keeps_link(&WarmPtyVerdict::Refused(crate::refusal::Refused::plain("no"))));
            assert!(warm_pty_keeps_link(&WarmPtyVerdict::Unavailable("sid".into())));
            assert!(warm_pty_keeps_link(&WarmPtyVerdict::Silent));
            assert!(!warm_pty_keeps_link(&WarmPtyVerdict::LinkDead));
        }
    }

    /// A warm pty is open when the acceptor acks it, not when the shell first
    /// prints: a command that prints nothing until it is typed to (`cat`, an
    /// editor waiting for a key) was read as a zombie link once the verify
    /// window passed, the link dropped and the shell refused.
    #[tokio::test]
    async fn a_warm_pty_is_open_on_the_acceptors_ack_without_output() {
        let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
        let m = mux.clone();
        tokio::spawn(async move {
            while !m.has_stream(L2_SID_BASE).await {
                tokio::task::yield_now().await;
            }
            m.on_stream_open_ack(L2_SID_BASE, json!({ "type": "pty-open-ack", "sid": L2_SID_BASE })).await;
        });
        let verdict = crate::l2::open_pty_stream_verified(
            &mux, "s", 80, 24, "xterm", "cat", None, None, None, Duration::from_millis(500),
        )
        .await;
        assert!(
            matches!(verdict, crate::l2::WarmPtyVerdict::Opened(sid, _, _) if sid == L2_SID_BASE),
            "an acked pty that has printed nothing is open"
        );
    }

    /// A warm REATTACH is resume-only from the bytes its client already
    /// showed, and the acceptor's ack verifies it: a session whose program
    /// printed nothing since has nothing to replay, and a verify that waited
    /// for output read that live link as a zombie and dropped it.
    #[tokio::test]
    async fn a_warm_reattach_is_resume_only_and_verified_by_the_ack() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let m = mux.clone();
        tokio::spawn(async move {
            while !m.has_stream(L2_SID_BASE).await {
                tokio::task::yield_now().await;
            }
            // The acceptor reattached; no output follows.
            loop {
                if let Some(tx) = m.take_open_ack(L2_SID_BASE).await {
                    let _ = tx.send(OpenOutcome::Opened(json!({ "type": "pty-open-ack", "sid": L2_SID_BASE })));
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        let verdict = crate::l2::open_pty_stream_verified(
            &mux, "s", 80, 24, "xterm", "", None, None, Some(42), Duration::from_secs(5),
        )
        .await;
        assert!(
            matches!(verdict, crate::l2::WarmPtyVerdict::Opened(sid, None, _) if sid == L2_SID_BASE),
            "an acked reattach with nothing to replay is open"
        );
        assert!(crate::daemon_ctl::warm_pty_keeps_link(&verdict));
        let sent = t.controls.lock().unwrap().clone();
        let open = sent.iter().find(|c| c["type"] == "pty-open").expect("a pty-open was sent");
        assert_eq!(open["resume"], json!(true), "a reattach never starts a fresh shell: {open}");
        assert_eq!(open["resume_from"], json!(42), "the replay starts where the client is: {open}");
        // A first open is not a reattach.
        let frame = crate::l2::warm::pty_open_frame(1, "s", 80, 24, "xterm", "", None, None, None);
        assert!(frame.get("resume").is_none() && frame.get("resume_from").is_none(), "{frame}");
    }

    /// A warm open rides the mux of the transport the link manager chose. A
    /// link replaced under the same peer id left the old mux (and its dead
    /// transport) in the map, so every open went into the closed link; the
    /// replacement numbers its sids on, because the peer fences any sid it
    /// already saw on that peer id.
    #[tokio::test]
    async fn a_replaced_paths_live_stream_is_reached_through_the_new_mux_and_holds_its_path() {
        use crate::host::NoHost;
        let log: Arc<dyn crate::host::LogSink> = Arc::new(crate::host::NoLog);
        let first: Arc<dyn Transport> = MockTransport::new();
        let second: Arc<dyn Transport> = MockTransport::new();
        let mut muxes = crate::l2::MuxMap::new();
        let a = crate::l2::mux_for_link(&mut muxes, "p", &first, Arc::new(NoHost), &log).await;
        let old_sid = a.alloc_sid();
        let mut old_rx = a.register_stream(old_sid).await.expect("registered");
        assert!(crate::l2::streams_ride(&first).await, "a live stream rides its path");
        // The link's path is replaced: new opens ride the new path's mux.
        let b = crate::l2::mux_for_link(&mut muxes, "p", &second, Arc::new(NoHost), &log).await;
        assert!(crate::l2::same_transport(&b.transport(), &second));
        let new_sid = b.alloc_sid();
        assert_ne!(new_sid, old_sid, "sids continue across the replacement");
        let _new_rx = b.register_stream(new_sid).await.expect("registered");
        // The receive loop routes by peer id to the current mux; the old
        // session's frame still reaches it.
        b.on_frame(old_sid, Bytes::from_static(b"old")).await;
        assert_eq!(old_rx.recv().await, Some(Some(Bytes::from_static(b"old"))), "the old session lost its frame");
        assert!(crate::l2::streams_ride(&first).await, "the old path is ridden while its stream lives");
        assert!(!b.holds(old_sid).await, "the old session moved into the new mux");
        // Its close, too, and with it the old path carries nothing.
        b.on_close(old_sid, None).await;
        assert_eq!(old_rx.recv().await, None, "the old session was not closed");
        assert!(!crate::l2::streams_ride(&first).await, "an ended stream still rides the old path");
        assert!(crate::l2::streams_ride(&second).await);
    }

    #[tokio::test]
    async fn a_replaced_link_gets_a_mux_on_the_live_transport() {
        let log: Arc<dyn crate::host::LogSink> = Arc::new(crate::host::NoLog);
        let mut muxes = crate::l2::MuxMap::new();
        let first: Arc<dyn Transport> = MockTransport::new();
        let a = crate::l2::mux_for_link(&mut muxes, "p", &first, Arc::new(NoHost), &log).await;
        let b = crate::l2::mux_for_link(&mut muxes, "p", &first, Arc::new(NoHost), &log).await;
        assert!(Arc::ptr_eq(&a, &b), "the same link keeps its mux");
        let used = a.alloc_sid();
        let second: Arc<dyn Transport> = MockTransport::new();
        let c = crate::l2::mux_for_link(&mut muxes, "p", &second, Arc::new(NoHost), &log).await;
        assert!(!Arc::ptr_eq(&a, &c), "a replaced link gets a new mux");
        assert!(crate::l2::same_transport(&c.transport(), &second), "on the live transport");
        assert!(Arc::ptr_eq(muxes.get("p").unwrap(), &c), "the map routes to it");
        assert!(c.alloc_sid() > used, "never a sid the peer already saw");
    }

    /// An open whose send fails releases the sid it registered: nothing is
    /// left in the table for a stream that never left.
    #[tokio::test]
    async fn a_failed_open_send_releases_its_sid() {
        let mux = Mux::new(MockTransport::new_failing_send(), Arc::new(NoHost));
        let verdict =
            crate::l2::open_stream_verified_reason(&mux, 22, Duration::from_millis(50)).await;
        assert!(matches!(verdict, crate::l2::WarmOpen::Dead(_)), "the link is gone");
        assert_eq!(mux.live_streams().await, 0);
        assert!(crate::l2::open_stream(&mux, 22).await.is_err());
        assert_eq!(mux.live_streams().await, 0);
        {
            let verdict = crate::l2::open_pty_stream_verified(
                &mux, "s", 80, 24, "xterm", "", None, None, None, Duration::from_millis(50),
            )
            .await;
            assert!(matches!(verdict, crate::l2::WarmPtyVerdict::LinkDead));
            assert_eq!(mux.live_streams().await, 0);
        }
    }

    /// Distinct host answers must survive simultaneous mux ownership, including
    /// constructing a later inert mux. No process install or test serialization.
    struct NamedHost(&'static str);

    #[async_trait]
    impl HostServices for NamedHost {
        fn settings_get_str(&self, key: &str) -> Option<String> {
            NoHost.settings_get_str(key)
        }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { NoHost.pairings() }
        fn is_self_uid(&self, my_uid: &str, peer_uid: Option<&str>) -> bool {
            NoHost.is_self_uid(my_uid, peer_uid)
        }
        fn rejoin_unwarned(&self) -> Duration {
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
        fn fleet_rv_present(&self) -> bool {
            NoHost.fleet_rv_present()
        }
        async fn connect_local_stream(
            &self,
            _host: &str,
            _port: u16,
        ) -> std::io::Result<tokio::net::TcpStream> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                self.0,
            ))
        }
        fn live_session_cut(&self, idev: Option<&[u8; 32]>) -> Option<crate::host::LiveCut> {
            idev.map(|_| crate::host::LiveCut {
                cause: LiveCutCause::Revoked,
                expires_at: None,
                reason: self.0.to_string(),
            })
        }
        fn revoke_recheck_interval(&self) -> Duration {
            Duration::from_millis(1)
        }
    }

    /// A host whose certificate/deadline cut (`live_session_cut`) the test
    /// controls.
    #[derive(Default)]
    struct TwoGateHost {
        cert_cut: StdMutex<Option<crate::host::LiveCut>>,
    }

    impl TwoGateHost {
        fn with_cert_cut(cause: LiveCutCause, reason: &str) -> Arc<Self> {
            let host = TwoGateHost::default();
            *host.cert_cut.lock().unwrap() = Some(crate::host::LiveCut {
                cause,
                expires_at: None,
                reason: reason.to_string(),
            });
            Arc::new(host)
        }
    }

    #[async_trait]
    impl HostServices for TwoGateHost {
        fn settings_get_str(&self, key: &str) -> Option<String> {
            NoHost.settings_get_str(key)
        }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { NoHost.pairings() }
        fn is_self_uid(&self, my_uid: &str, peer_uid: Option<&str>) -> bool {
            NoHost.is_self_uid(my_uid, peer_uid)
        }
        fn rejoin_unwarned(&self) -> Duration {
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
        fn fleet_rv_present(&self) -> bool {
            NoHost.fleet_rv_present()
        }
        fn live_session_cut(&self, idev: Option<&[u8; 32]>) -> Option<crate::host::LiveCut> {
            idev.and_then(|_| self.cert_cut.lock().unwrap().clone())
        }
        fn revoke_recheck_interval(&self) -> Duration {
            Duration::from_millis(1)
        }
    }

    /// Serve one stream until it ends or the bound passes, returning whether it
    /// ended inside the bound. The client half is held open (a live ssh data
    /// pipe with no traffic) so only the revoke tick can end it.
    async fn serve_until_terminal(
        host: Arc<TwoGateHost>,
        sid: u32,
        bound: Duration,
    ) -> (Arc<MockTransport>, Arc<Mux>, bool) {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), host);
        let rx = mux.register(sid).await.expect("fresh sid registers");
        let (_client, socket) = tokio::io::duplex(64);
        let ended = tokio::time::timeout(
            bound,
            serve_stream(mux.clone(), sid, socket, rx, true, None, Some([7; 32]), None),
        )
        .await
        .is_ok();
        (t, mux, ended)
    }



    /// Reason precedence: forget/certificate revocation are decided by
    /// `live_session_cut` first, and the capability question is never allowed
    /// to replace their words (a revoked device must read "device revoked", a
    /// forgotten one "not recognized").
    #[tokio::test]
    async fn certificate_and_forget_cuts_keep_their_reason_precedence() {
        for (cause, reason) in [
            (LiveCutCause::Revoked, "device revoked"),
            (
                LiveCutCause::Forgotten,
                "this device is not recognized here: it was forgotten, or was never paired",
            ),
        ] {
            let host = TwoGateHost::with_cert_cut(cause, reason);
            let sid = L2_SID_BASE | 103;
            let (t, mux, ended) =
                serve_until_terminal(host.clone(), sid, Duration::from_secs(5)).await;
            assert!(ended, "{cause:?} did not end the live stream");
            assert_eq!(mux.live_streams().await, 0);
            let controls = t.controls.lock().unwrap();
            assert!(
                controls.iter().any(|v| v["type"] == "l2-close" && v["err"] == reason),
                "{cause:?} must close with '{reason}', got: {controls:?}"
            );
        }
    }


    /// INITIATOR-side warm exec routing: an ack/close reaches only the sid it
    /// names, a revocation reaches every in-flight exec on the link, and
    /// dropping the stream retires the waiter so a late frame cannot wake it.
    #[tokio::test]
    async fn warm_exec_initiator_frames_route_by_sid_and_retire_with_the_stream() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 21;
        let other = L2_SID_BASE | 22;
        let _stream = mux.register_stream(sid).await.unwrap();
        let mut ctl = mux.register_exec_initiator(sid).await;

        let ack = json!({ "type": "exec-open-ack", "sid": sid });
        assert!(mux.on_exec_initiator_frame(sid, ack.clone()).await);
        assert_eq!(ctl.recv().await, Some(ack.clone()));
        assert!(
            !mux.on_exec_initiator_frame(other, ack).await,
            "wrong sid has no waiter"
        );

        let revoked = json!({ "type": "link-revoked", "reason": "forgotten" });
        mux.on_link_revoked(revoked.clone()).await;
        assert_eq!(ctl.recv().await, Some(revoked));

        mux.drop_stream(sid).await;
        assert!(
            !mux.on_exec_initiator_frame(sid, json!({ "type": "exec-close", "sid": sid }))
                .await,
            "a closed warm exec must not keep a live waiter"
        );
        assert!(ctl.recv().await.is_none(), "the waiter channel is dropped");
    }

    /// The per-exec channel is bounded and its delivery is `try_send`, so a
    /// revocation can be lost there when the channel is full. The link keeps
    /// its own record, which a warm exec ending on a transport failure reads:
    /// a full queue must not turn the refusal into "the link died".
    #[tokio::test]
    async fn a_revocation_lost_to_a_full_exec_queue_is_still_recorded_on_the_link() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 23;
        let _stream = mux.register_stream(sid).await.unwrap();
        let mut ctl = mux.register_exec_initiator(sid).await;
        assert!(mux.link_revoked().is_none(), "no refusal before one arrives");
        // Far more than the queue's bound, so it is certainly full.
        for _ in 0..1000 {
            assert!(
                mux.on_exec_initiator_frame(sid, json!({ "type": "exec-alive-ack", "sid": sid }))
                    .await
            );
        }
        let revoked = json!({ "type": "link-revoked", "reason": "forgotten" });
        mux.on_link_revoked(revoked.clone()).await;
        let mut seen = false;
        while let Ok(v) = ctl.try_recv() {
            seen |= v["type"].as_str() == Some("link-revoked");
        }
        assert!(!seen, "the full queue dropped it (the case this record exists for)");
        assert_eq!(mux.link_revoked(), Some(revoked), "the link must keep the refusal");
    }

    /// The record is why the link is dying, so the teardown keeps it for the
    /// exec that is about to read it.
    #[tokio::test]
    async fn a_recorded_revocation_survives_shutdown_all() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let revoked = json!({ "type": "link-revoked", "reason": "forgotten" });
        assert!(mux.on_link_revoked(revoked.clone()).await, "the first refusal is recorded");
        mux.shutdown_all().await;
        assert_eq!(mux.link_revoked(), Some(revoked));
    }

    fn acks_sent(t: &MockTransport) -> Vec<Value> {
        t.controls
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["type"].as_str() == Some("link-revoked-ack"))
            .cloned()
            .collect()
    }

    async fn settle() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    /// The receiving side: the ack answers the frame's own nonce, and only
    /// once the refusal is recorded on the link. Two cuts of one peer (two
    /// frames, two nonces) each get their own answer, even though only the
    /// first refusal is kept as the record. A repeated nonce is not answered
    /// again, and a flood of nonces is capped.
    #[tokio::test]
    async fn every_distinct_refusal_nonce_is_acknowledged_once_after_recording() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let transport: Arc<dyn Transport> = t.clone();
        let first = json!({ "type": "link-revoked", "reason": "forgotten", "nonce": "n-1" });
        assert_eq!(
            answer_link_revoked(Some(&mux), vec![transport.clone()], &first).await,
            RevokedAnswer::Acked(1)
        );
        assert_eq!(mux.link_revoked(), Some(first.clone()), "acked before it was recorded");
        let second = json!({ "type": "link-revoked", "reason": "forgotten", "nonce": "n-2" });
        assert_eq!(
            answer_link_revoked(Some(&mux), vec![transport.clone()], &second).await,
            RevokedAnswer::Acked(1),
            "a second cut's frame was not answered (its own nonce)"
        );
        assert_eq!(
            answer_link_revoked(Some(&mux), vec![transport.clone()], &first).await,
            RevokedAnswer::Repeat
        );
        settle().await;
        let nonces: Vec<String> =
            acks_sent(&t).iter().map(|a| a["nonce"].as_str().unwrap_or("").to_string()).collect();
        assert_eq!(nonces, vec!["n-1".to_string(), "n-2".to_string()]);
        for i in 0..50 {
            let spam = json!({ "type": "link-revoked", "reason": "x", "nonce": format!("spam-{i}") });
            let _ = answer_link_revoked(Some(&mux), vec![transport.clone()], &spam).await;
        }
        settle().await;
        assert_eq!(acks_sent(&t).len(), MAX_REVOKED_ACKS, "a flood of nonces was not capped");
        assert_eq!(mux.link_revoked(), Some(first), "a later frame replaced the first record");
    }

    /// The answer goes back on the transport that CARRIED the frame and on the
    /// link's current one when the two differ, with the same nonce.
    #[tokio::test]
    async fn the_ack_goes_back_on_the_carrying_transport_and_the_current_one() {
        let carried = MockTransport::new();
        let current = MockTransport::new();
        let mux = Mux::new(current.clone(), Arc::new(NoHost));
        let v = json!({ "type": "link-revoked", "reason": "forgotten", "nonce": "n-c" });
        let ts: Vec<Arc<dyn Transport>> =
            vec![carried.clone() as Arc<dyn Transport>, current.clone() as Arc<dyn Transport>];
        assert_eq!(answer_link_revoked(Some(&mux), ts, &v).await, RevokedAnswer::Acked(2));
        settle().await;
        assert_eq!(acks_sent(&carried).len(), 1, "no ack on the carrying transport");
        assert_eq!(acks_sent(&current).len(), 1, "no ack on the current transport");
        assert_eq!(acks_sent(&carried)[0]["nonce"], "n-c");
    }

    /// No nonce (an older peer): recorded, not answered. No mux: nothing was
    /// recorded, so nothing is answered. No transport: recorded, nothing to
    /// answer on, and no panic.
    #[tokio::test]
    async fn a_revocation_is_not_acknowledged_without_a_nonce_a_mux_or_a_transport() {
        let t = MockTransport::new();
        let transport: Arc<dyn Transport> = t.clone();

        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let bare = json!({ "type": "link-revoked", "reason": "forgotten" });
        assert_eq!(
            answer_link_revoked(Some(&mux), vec![transport.clone()], &bare).await,
            RevokedAnswer::NoNonce
        );
        assert_eq!(mux.link_revoked(), Some(bare), "a frame without a nonce is still recorded");

        let with_nonce = json!({ "type": "link-revoked", "reason": "forgotten", "nonce": "n-2" });
        assert_eq!(
            answer_link_revoked(None, vec![transport.clone()], &with_nonce).await,
            RevokedAnswer::NoMux
        );

        let other = Mux::new(t.clone(), Arc::new(NoHost));
        assert_eq!(
            answer_link_revoked(Some(&other), Vec::new(), &with_nonce).await,
            RevokedAnswer::NoTransport
        );
        assert_eq!(other.link_revoked(), Some(with_nonce), "no transport must not lose the record");

        settle().await;
        assert!(acks_sent(&t).is_empty(), "an ack went out: {:?}", acks_sent(&t));
    }

    #[cfg(feature = "forward-server")]
    #[tokio::test]
    async fn simultaneous_muxes_dial_through_their_own_hosts_without_fallback() {
        let ta = MockTransport::new();
        let tb = MockTransport::new();
        let inert_transport = MockTransport::new();
        let a = Mux::new(ta.clone(), Arc::new(NamedHost("host-a")));
        let b = Mux::with_host(tb.clone(), Arc::new(NamedHost("host-b")));
        let inert = Mux::new(inert_transport.clone(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 12;
        let ra = a.register(sid).await.unwrap();
        let rb = b.register(sid).await.unwrap();
        let ri = inert.register(sid).await.unwrap();
        tokio::join!(
            a.clone()
                .dial_and_serve(sid, "127.0.0.1".into(), 9, ra, None, None),
            b.clone()
                .dial_and_serve(sid, "127.0.0.1".into(), 9, rb, None, None),
            inert
                .clone()
                .dial_and_serve(sid, "127.0.0.1".into(), 9, ri, None, None),
        );
        for (mux, transport, reason) in [
            (a, ta, "host-a"),
            (b, tb, "host-b"),
            (inert, inert_transport, "does not open local sockets"),
        ] {
            assert_eq!(mux.live_streams().await, 0);
            let controls = transport.controls.lock().unwrap();
            assert_eq!(controls.len(), 1, "failed dial must close, never ack");
            assert_eq!(controls[0]["type"], "l2-close");
            assert!(controls[0]["err"].as_str().unwrap().contains(reason));
        }
    }

    /// A host that decides from a real access store on disk (`TestMesh`),
    /// with a short revocation tick and no certificate cut.
    struct StoreHost {
        dir: std::path::PathBuf,
        me: [u8; 32],
    }

    #[async_trait]
    impl HostServices for StoreHost {
        fn settings_get_str(&self, key: &str) -> Option<String> {
            NoHost.settings_get_str(key)
        }
        fn pairings(&self) -> Vec<crate::recv::store::Pairing> { NoHost.pairings() }
        fn is_self_uid(&self, my_uid: &str, peer_uid: Option<&str>) -> bool {
            NoHost.is_self_uid(my_uid, peer_uid)
        }
        fn rejoin_unwarned(&self) -> Duration {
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
        fn fleet_rv_present(&self) -> bool {
            false
        }
        fn config_dir(&self) -> std::path::PathBuf {
            self.dir.clone()
        }
        fn device_pubkey_bytes(&self) -> Option<[u8; 32]> {
            Some(self.me)
        }
        fn now_secs(&self) -> u64 {
            crate::access_store::now_utc_secs()
        }
        fn revoke_recheck_interval(&self) -> Duration {
            Duration::from_millis(10)
        }
        fn live_session_cut(&self, _idev: Option<&[u8; 32]>) -> Option<crate::host::LiveCut> {
            None
        }
    }

    /// A live L2 stream (a forward, an ssh tunnel) is re-asked on every
    /// revocation tick: it runs while its grant holds and ends, with the
    /// engine's refusal, once the grant is revoked. Before, nothing pinned this:
    /// a `serve_stream` that stopped passing `recheck` on compiled and passed.
    #[tokio::test]
    async fn a_live_stream_ends_when_its_grant_is_revoked() {
        const ME: [u8; 32] = [0x61; 32];
        const PEER: [u8; 32] = [0x62; 32];
        let mesh = crate::access_gate::test_store::TestMesh::new(ME, &[PEER]);
        let grant = mesh.grant(PEER, tunlion_objects::Verb::Shell);
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(StoreHost { dir: mesh.dir.clone(), me: ME }));
        let sid = L2_SID_BASE | 31;
        let rx = mux.register(sid).await.unwrap();
        let (_client, socket) = tokio::io::duplex(64);
        let recheck = Some(StreamRecheck {
            cache: crate::access_store::SharedAccessStore::new(),
            ask: crate::access_gate::use_ask(tunlion_access::Verb::Shell),
            what: "shell",
        });
        let serve = tokio::spawn(serve_stream(mux.clone(), sid, socket, rx, true, None, Some(PEER), recheck));
        // Many ticks with the grant in place: the stream keeps running.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!serve.is_finished(), "a stream whose grant holds ended");
        mesh.owner(tunlion_objects::Object::Revoke { grant });
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .expect("a stream whose grant was revoked kept running")
            .unwrap();
        let controls = t.controls.lock().unwrap();
        assert!(
            controls.iter().any(|v| v["type"] == "l2-close"
                && v["sid"] == sid
                && v["err"].as_str().is_some_and(|e| !e.is_empty())),
            "the close carries the refusal: {controls:?}"
        );
    }

    #[tokio::test]
    async fn simultaneous_muxes_recheck_live_sessions_with_their_own_hosts() {
        let ta = MockTransport::new();
        let tb = MockTransport::new();
        let a = Mux::new(ta.clone(), Arc::new(NamedHost("cut-a")));
        let b = Mux::new(tb.clone(), Arc::new(NamedHost("cut-b")));
        let sid = L2_SID_BASE | 13;
        let ra = a.register(sid).await.unwrap();
        let rb = b.register(sid).await.unwrap();
        let (_client_a, socket_a) = tokio::io::duplex(64);
        let (_client_b, socket_b) = tokio::io::duplex(64);
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                serve_stream(a.clone(), sid, socket_a, ra, true, None, Some([1; 32]), None),
                serve_stream(b.clone(), sid, socket_b, rb, true, None, Some([1; 32]), None),
            );
        })
        .await
        .expect("both hosts must independently terminate their live streams");
        for (mux, transport, reason) in [(a, ta, "cut-a"), (b, tb, "cut-b")] {
            assert_eq!(mux.live_streams().await, 0);
            let controls = transport.controls.lock().unwrap();
            assert!(controls
                .iter()
                .any(|v| v["type"] == "l2-close" && v["err"] == reason));
        }
    }
    #[tokio::test]
    async fn on_frame_resets_full_pipe_instead_of_parking() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 77;
        let _rx = mux.register_stream(sid).await.expect("fresh sid registers");
        // Fill the 256-slot pipe with NOBODY reading (stalled consumer).
        for _ in 0..256 {
            mux.on_frame(sid, bytes::Bytes::from_static(b"x")).await;
        }
        assert!(
            mux.streams.lock().await.contains_key(&sid),
            "a full-but-live pipe stays registered"
        );
        // The 257th frame must reset promptly, never park the caller.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            mux.on_frame(sid, bytes::Bytes::from_static(b"y")),
        )
        .await
        .expect("on_frame never parks, even on a full pipe");
        assert!(
            !mux.streams.lock().await.contains_key(&sid),
            "full pipe resets (drops) the stream"
        );
        let controls = t.controls.lock().unwrap();
        assert!(
            controls.iter().any(
                |v| v.get("type").and_then(|x| x.as_str()) == Some("l2-close")
                    && v.get("sid").and_then(|x| x.as_u64()) == Some(sid as u64)
                    && v.get("err")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .contains("flooded")
            ),
            "reset carries an l2-close naming the flood, got: {controls:?}"
        );
    }

    /// The open-ack is delivered from the event loop like a data frame, so it
    /// must never park on a stalled consumer's full pipe either: it resets the
    /// stream the way `on_frame` does and returns at once.
    #[tokio::test]
    async fn on_open_ack_resets_full_pipe_instead_of_parking() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        // A sid this end opened: MockTransport is not the sid answerer, and
        // alloc_sid hands out sids without the answerer bit.
        let sid = mux.alloc_sid();
        let _rx = mux.register_stream(sid).await.expect("fresh sid registers");
        for _ in 0..256 {
            mux.on_frame(sid, bytes::Bytes::from_static(b"x")).await;
        }
        assert!(
            mux.streams.lock().await.contains_key(&sid),
            "a full-but-live pipe stays registered"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), mux.on_open_ack(sid))
            .await
            .expect("on_open_ack never parks, even on a full pipe");
        assert!(
            !mux.streams.lock().await.contains_key(&sid),
            "a full pipe resets (drops) the stream"
        );
        let controls = t.controls.lock().unwrap();
        assert!(
            controls.iter().any(|v| v["type"] == "l2-close"
                && v["sid"].as_u64() == Some(sid as u64)
                && v["err"].as_str().unwrap_or("").contains("flooded")),
            "the reset carries an l2-close naming the flood, got: {controls:?}"
        );
    }

    /// An ack is the peer answering an open THIS end sent. An ack naming a
    /// sid this end did not open (one the peer allocated, or one this end
    /// accepted) must write nothing and leave the stream table unchanged.
    #[tokio::test]
    async fn on_open_ack_ignores_a_sid_this_end_did_not_open() {
        let t = MockTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        // The peer's allocation carries the answerer bit this end lacks.
        let peer_sid = L2_SID_BASE | 0x4000_0000 | 5;
        let mut rx = mux.register_stream(peer_sid).await.expect("fresh sid registers");
        let before = {
            let mut sids = mux.live_sids().await;
            sids.sort_unstable();
            sids
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), mux.on_open_ack(peer_sid))
            .await
            .expect("on_open_ack never parks");
        assert!(
            rx.try_recv().is_err(),
            "an ack for a sid this end did not open must deliver nothing"
        );
        let after = {
            let mut sids = mux.live_sids().await;
            sids.sort_unstable();
            sids
        };
        assert_eq!(before, after, "the stream table is unchanged");
        assert!(
            t.controls.lock().unwrap().is_empty(),
            "an ignored ack sends no control"
        );

        // A sid with this end's parity that this end ACCEPTED (the peer chose
        // it) is not ours either.
        let accepted_sid = L2_SID_BASE | 9;
        let mut rx2 = mux.register_stream(accepted_sid).await.expect("fresh sid registers");
        mux.accepted.lock().await.insert(accepted_sid, ());
        mux.on_open_ack(accepted_sid).await;
        assert!(
            rx2.try_recv().is_err(),
            "an ack for an accepted sid must deliver nothing"
        );
        assert!(mux.has_stream(accepted_sid).await, "the accepted stream is untouched");

        // Control: the ack for a sid this end did open is delivered.
        let ours = mux.alloc_sid();
        let mut rx3 = mux.register_stream(ours).await.expect("fresh sid registers");
        mux.on_open_ack(ours).await;
        assert_eq!(
            rx3.try_recv().ok(),
            Some(Some(Bytes::new())),
            "the ack for our own open is the empty liveness marker"
        );
    }

    /// H-1: the per-link stream cap refuses opens beyond MAX_STREAMS_PER_LINK with
    /// an `l2-close{err:"too many streams"}`, and does NOT register the stream.
    #[cfg(feature = "forward-server")]
    #[tokio::test]
    async fn per_link_stream_cap_refuses_over_limit() {
        // This end answers, so the peer's opens (L2_SID_BASE | n) are in the
        // peer's half and pass the half check.
        let mux = Mux::new(MockTransport::new_answerer(), Arc::new(NoHost));
        // Fill to the cap with accepted opens (they register pipes).
        for i in 0..MAX_STREAMS_PER_LINK as u32 {
            let sid = L2_SID_BASE | (i + 1);
            match mux.accept_control(&open_msg(sid), false).await {
                OpenVerdict::Accept { .. } => {}
                other => panic!(
                    "expected Accept under cap, got {:?}",
                    std::mem::discriminant(&other)
                ),
            }
        }
        assert_eq!(mux.live_streams().await, MAX_STREAMS_PER_LINK);
        // One more must be denied with the cap error, leaving the table unchanged.
        let over = L2_SID_BASE | 9999;
        match mux.accept_control(&open_msg(over), false).await {
            OpenVerdict::Deny { sid, err } => {
                assert_eq!(sid, over);
                assert_eq!(err, "too many streams");
            }
            other => panic!(
                "expected Deny over cap, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        assert_eq!(
            mux.live_streams().await,
            MAX_STREAMS_PER_LINK,
            "over-cap open must not register"
        );
        // The denied sid is not stuck in `accepted` (can retry once room frees).
        assert!(!mux.accepted.lock().await.contains_key(&over));
    }

    /// SECURITY (sid collision): a second `register` for an ALREADY-LIVE sid must
    /// be REFUSED (return None), NOT silently overwrite the existing StreamHandle.
    /// An overwrite drops the first handle's read pump WITHOUT abort() (leaking a
    /// parked socket) while `streams.len()` stays flat (defeating the H-1 cap) and
    /// redirects the sid's inbound frames to the new stream. The peer chooses the
    /// sid, so this is a peer-triggerable protocol error, and `register` is the
    /// single structural chokepoint that refuses it.
    #[tokio::test]
    async fn register_refuses_duplicate_live_sid() {
        let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 42;
        let mut rx1 = mux.register(sid).await.expect("first register succeeds");
        assert_eq!(mux.live_streams().await, 1);

        // Second register for the SAME live sid is refused (no new channel).
        assert!(
            mux.register(sid).await.is_none(),
            "duplicate register on a live sid must be refused, not overwrite"
        );
        // Table unchanged: still exactly one stream for S.
        assert_eq!(
            mux.live_streams().await,
            1,
            "refused register must not change the table"
        );

        // The ORIGINAL handle is intact: an inbound frame for S still reaches rx1,
        // proving its tx was NOT replaced by a second register's fresh channel.
        mux.on_frame(sid, Bytes::from_static(b"hello")).await;
        match rx1.recv().await {
            Some(Some(bytes)) => assert_eq!(&bytes[..], b"hello"),
            other => panic!("original stream channel broken after refused register: {other:?}"),
        }
    }

    /// A detached session's late cleanup must not free a NEWER stream that
    /// reused the same sid. Generations make the release conditional.
    #[tokio::test]
    async fn drop_stream_if_spares_a_new_generation_on_the_same_sid() {
        let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 55;
        let _old = mux.register_stream(sid).await.expect("first generation");
        let old = mux
            .stream_generation(sid)
            .await
            .expect("generation recorded");
        mux.drop_stream(sid).await;
        let _new = mux.register_stream(sid).await.expect("sid reused");
        let new = mux.stream_generation(sid).await.expect("new generation");
        assert_ne!(old, new, "a reused sid gets a fresh identity");

        // The OLD generation's cleanup is a no-op against the new stream.
        mux.drop_stream_if(sid, old).await;
        assert!(
            mux.has_stream(sid).await,
            "old cleanup must not free the new stream"
        );
        // The CURRENT generation releases it.
        mux.drop_stream_if(sid, new).await;
        assert!(!mux.has_stream(sid).await);
        assert_eq!(mux.live_resizers().await, 0);
    }

    /// PTY sids are monotonic: a retired sid cannot start a new stream, and a
    /// late `l2-close` for it cannot reach the newer stream.
    #[tokio::test]
    async fn pty_sids_are_monotonic_and_late_close_after_retire_is_harmless() {
        // This end answers, so the peer's PTY sids (L2_SID_BASE | n) are in
        // the peer's half, the one the watermark fences.
        let mux = Mux::new(MockTransport::new_answerer(), Arc::new(NoHost));
        let sid1 = L2_SID_BASE | 60;
        let _old = mux
            .register_pty_stream(sid1, "session-a".into())
            .await
            .expect("first PTY sid");
        mux.drop_stream(sid1).await;
        assert!(mux.pty_sid_retired(sid1));
        assert!(
            mux.register_pty_stream(sid1, "session-b".into())
                .await
                .is_none(),
            "a retired sid must not start a new generation"
        );
        assert!(
            mux.register_stream(sid1).await.is_none(),
            "another stream kind may not reuse a retired PTY sid either"
        );

        let sid2 = sid1 + 1;
        let _new = mux
            .register_pty_stream(sid2, "session-b".into())
            .await
            .expect("higher sid is fresh");
        let (tx, _rrx) = tokio::sync::mpsc::unbounded_channel();
        mux.register_resizer(sid2, tx).await;

        // The peer's delayed close for the retired sid names no live stream.
        mux.on_close(sid1, Some(crate::refusal::Refused::plain("late"))).await;
        assert!(mux.has_stream(sid2).await);
        assert_eq!(mux.live_resizers().await, 1);
    }

    /// An old generation's cleanup cannot remove aux entries that belong to a
    /// registration that raced in after it. The stream-table lock spans both
    /// removals, so no new registration can land in the gap.
    #[tokio::test]
    async fn old_generation_cleanup_cannot_remove_new_aux_entries() {
        let sid = L2_SID_BASE | 70;
        for _ in 0..200 {
            let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
            // Generic stream: the PTY monotonic watermark is irrelevant here;
            // this test is about aux entries racing with a same-sid generation.
            let _old = mux.register_stream(sid).await.expect("old generation");
            let gen = mux.stream_generation(sid).await.expect("generation");
            let cleanup = {
                let mux = mux.clone();
                tokio::spawn(async move { mux.drop_stream_if(sid, gen).await })
            };

            // Races the cleanup. A success means this is the NEW generation and
            // its aux entries must survive the old cleanup.
            if mux.register_stream(sid).await.is_some() {
                let (tx, _rrx) = tokio::sync::mpsc::unbounded_channel();
                mux.register_resizer(sid, tx).await;
                let _ack = mux.arm_open_ack(sid).await;
                cleanup.await.expect("cleanup task");
                assert!(
                    mux.has_stream(sid).await,
                    "old cleanup removed the racing new stream"
                );
                assert_eq!(
                    mux.live_resizers().await,
                    1,
                    "old cleanup removed the new resizer"
                );
                assert!(
                    mux.take_open_ack(sid).await.is_some(),
                    "old cleanup removed the new open waiter"
                );
            } else {
                cleanup.await.expect("cleanup task");
            }
        }
    }

    /// SECURITY (cross-stream collision): the exact shipped bug. A pty/mount open
    /// registers a stream at sid S through the bare insert (bypassing the l2-open
    /// `accepted` guard); a later `l2-open` naming the SAME S must be DENIED
    /// ("sid in use") rather than displace the pre-existing stream. `register` is
    /// now the chokepoint so every stream type inherits the protection.
    #[cfg(feature = "forward-server")]
    #[tokio::test]
    async fn accept_control_denies_open_on_live_foreign_sid() {
        // This end answers, so the peer's open (L2_SID_BASE | 7) is in the
        // peer's half and reaches the collision rule.
        let mux = Mux::new(MockTransport::new_answerer(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 7;
        // A pty/mount claims S via register_stream (a path that never touches the
        // `accepted` map, so the l2-open acceptor cannot see it there).
        let mut rx_orig = mux
            .register_stream(sid)
            .await
            .expect("first claim succeeds");
        assert_eq!(mux.live_streams().await, 1);

        // A peer now opens an l2 forward naming the SAME sid.
        match mux.accept_control(&open_msg(sid), false).await {
            OpenVerdict::Deny { sid: dsid, err } => {
                assert_eq!(dsid, sid);
                assert_eq!(err, "sid in use");
            }
            other => panic!(
                "expected Deny on live-sid reuse, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        // Still exactly one stream, and the colliding open left no `accepted` wedge.
        assert_eq!(
            mux.live_streams().await,
            1,
            "collision must not add or replace a stream"
        );
        assert!(
            !mux.accepted.lock().await.contains_key(&sid),
            "denied open must not wedge `accepted`"
        );
        // The surviving stream is the ORIGINAL: an inbound frame still reaches rx_orig.
        mux.on_frame(sid, Bytes::from_static(b"orig")).await;
        match rx_orig.recv().await {
            Some(Some(b)) => assert_eq!(&b[..], b"orig"),
            other => panic!("original stream displaced by colliding open: {other:?}"),
        }
    }

    /// SECURITY (sid truncation): a wire `sid` that does not fit in u32 must be
    /// REJECTED by `wire_sid`, never truncated. `0x1_8000_0000 as u32 ==
    /// 0x8000_0000` would otherwise pass `is_l2_sid` and alias a legit high-half
    /// sid; a missing sid must be rejected too, never defaulted to 0.
    #[test]
    fn wire_sid_rejects_out_of_range_and_missing() {
        // In range: parsed exactly.
        assert_eq!(
            wire_sid(&json!({ "sid": 0x8000_0000u64 })),
            Some(0x8000_0000)
        );
        assert_eq!(wire_sid(&json!({ "sid": 0u64 })), Some(0));
        assert_eq!(wire_sid(&json!({ "sid": u32::MAX as u64 })), Some(u32::MAX));
        // The aliasing attack value: 0x1_8000_0000 must NOT become 0x8000_0000.
        let attack = 0x1_8000_0000u64;
        assert_eq!(
            attack as u32, 0x8000_0000,
            "precondition: a bare cast truncates"
        );
        assert_eq!(
            wire_sid(&json!({ "sid": attack })),
            None,
            "oversized sid must be refused, not wrapped"
        );
        // Just past the boundary is rejected, not wrapped to 0.
        assert_eq!(wire_sid(&json!({ "sid": (u32::MAX as u64) + 1 })), None);
        // Missing sid: rejected, NOT defaulted to 0.
        assert_eq!(wire_sid(&json!({ "type": "l2-open" })), None);
    }

    /// The seam's inert semantics: an explicitly inert host cannot be made
    /// to dial a peer-named target. The refusal takes the same `l2-close` path a
    /// failed dial always took, and the open is never acked.
    #[cfg(feature = "forward-server")]
    #[tokio::test]
    async fn inert_host_refuses_a_peer_requested_dial() {
        let t = MockTransport::new();
        let mux = Mux::with_host(t.clone(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 11;
        let rx = mux.register(sid).await.expect("fresh sid registers");
        mux.clone()
            .dial_and_serve(sid, "127.0.0.1".to_string(), 9, rx, None, None)
            .await;
        {
            let controls = t.controls.lock().unwrap();
            assert!(
                !controls.iter().any(|v| v["type"] == "l2-open-ack"),
                "an inert host must not ack an open it did not dial: {controls:?}"
            );
            assert!(
                controls.iter().any(|v| v["type"] == "l2-close"
                    && v["sid"].as_u64() == Some(sid as u64)
                    && v["err"]
                        .as_str()
                        .unwrap_or("")
                        .contains("does not open local sockets")),
                "the refusal must ride the usual l2-close: {controls:?}"
            );
        }
        assert_eq!(
            mux.live_streams().await,
            0,
            "a refused dial must drop its stream"
        );
    }

    /// A transport whose liveness we can flip, to prove the daemon bridge tears
    /// down on transport death (not just on a clean FIN) even with an IDLE client.
    struct KillableTransport {
        alive: std::sync::atomic::AtomicBool,
    }
    impl KillableTransport {
        fn new() -> Arc<Self> {
            Arc::new(KillableTransport {
                alive: std::sync::atomic::AtomicBool::new(true),
            })
        }
        fn kill(&self) {
            self.alive.store(false, Ordering::SeqCst);
        }
    }
    #[async_trait]
    impl Transport for KillableTransport {
        async fn send_control(&self, _msg: &Value) -> Result<()> {
            Ok(())
        }
        async fn send_frame(&self, _sid: u32, _offset: u64, _payload: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn flush(&self) -> Result<()> {
            Ok(())
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }
        fn is_dead(&self) -> bool {
            !self.alive.load(Ordering::SeqCst)
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// Regression for the warm-pty deadlock: the daemon bridge (`serve_stream`) must
    /// tear down when the PEER TRANSPORT dies even while the local client is IDLE.
    /// The client->peer reader parks on the silent client socket and never notices
    /// the death; awaiting only that reader (the old code) hung the warm bridge - and
    /// the user's warm pty - until they happened to type. The liveness ticker now
    /// catches it: with an idle client and a killed transport, this returns instead
    /// of blocking forever.
    #[tokio::test]
    async fn serve_stream_tears_down_on_transport_death_with_idle_client() {
        let t = KillableTransport::new();
        let mux = Mux::new(t.clone(), Arc::new(NoHost));
        let sid = L2_SID_BASE | 7;
        let rx = mux.register(sid).await.expect("fresh sid registers");
        // A duplex pair: one half is the bridge's "client socket", the other we keep
        // and NEVER write to, so the reader stays parked (the deadlock precondition).
        let (client, server_side) = tokio::io::duplex(1024);
        let bridge = tokio::spawn(serve_stream(
            mux.clone(),
            sid,
            server_side,
            rx,
            true,
            None,
            None,
            None,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await; // let the reader park
        t.kill(); // transport dies with no clean FIN and no client input
        let r = tokio::time::timeout(Duration::from_secs(4), bridge).await;
        assert!(
            r.is_ok(),
            "serve_stream deadlocked on an idle client after transport death"
        );
        drop(client);
    }

    #[tokio::test]
    async fn closed_sid_drops_late_frames_quietly() {
        let mux = Mux::new(MockTransport::new(), Arc::new(NoHost));
        let sid = mux.alloc_sid();
        assert_eq!(sid, L2_SID_BASE);
        let _rx = mux.register_stream(sid).await.expect("registered");
        mux.drop_stream(sid).await;
        assert!(
            mux.closed_sids.lock().unwrap().contains(&sid),
            "closed sid must be tracked so late frames do not log unknown-sid"
        );
        mux.on_frame(sid, Bytes::from_static(&[0u8; 12])).await;
    }
}
