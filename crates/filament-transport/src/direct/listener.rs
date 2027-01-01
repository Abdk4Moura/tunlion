//! The daemon's one direct-QUIC socket, on the port [`super::port`] decides.
//!
//! Every direct attempt of the daemon dials from this socket and is reached on
//! it, so a firewalled host opens one UDP port for direct connections and a
//! port-preserving NAT maps one port for every peer. Before it, each attempt
//! bound a fresh ephemeral port, and a peer's direct dial to a firewalled host
//! always landed on a port no rule could name.
//!
//! One socket serves many attempts, so an inbound connection is matched to
//! its attempt here instead of by the port it arrived on. Each attempt
//! registers its pair secret's key and the two devices of the link
//! ([`DirectListener::expect`]: this end's uid and the peer's). The dialer's
//! tag is bound to both uids (`handshake::auth_tag_bound`), so the one
//! registered attempt it verifies against IS the attempt for that device: a
//! sibling's dial under the shared fleet secret cannot verify as another
//! sibling's, whatever order the attempts started in. A tag that verifies
//! against no attempt, or against more than one, is closed.
//!
//! An Initial from an address QUIC has not validated is answered with a
//! Retry (one round trip) and takes no slot, so spoofed source addresses
//! cannot fill them. Every validated inbound connection holds one of a
//! bounded number of slots while it authenticates, at most
//! [`MAX_PER_SOURCE`] per source address, and must send its tag within
//! [`TAG_BUDGET`] of its handshake, so handshakes that never send a tag
//! cannot keep everyone else out. A tag that arrives before its attempt has
//! named the peer waits up to [`PARK_BUDGET`] for the claim to change.
//!
//! When the listener's endpoint ends (its accept loop returns), [`live`]
//! notices and binds a new one, so later attempts never get a dead socket.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use quinn::{Endpoint, RecvStream, SendStream};

use super::handshake::LinkIds;
use super::port::{self, DirectPort};

/// How long an inbound connection has to complete its QUIC handshake.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(10);
/// How long, after its handshake, an inbound connection has to send its tag:
/// the dialer writes it in its first flight on the connection, so a round
/// trip and a retransmit are plenty.
pub(crate) const TAG_BUDGET: Duration = Duration::from_secs(2);
/// Inbound connections authenticating at once; more are refused.
const MAX_INFLIGHT_ACCEPTS: usize = 32;
/// Of those, at most this many from one source address.
pub(crate) const MAX_PER_SOURCE: usize = 4;
/// How long a tagged connection that no claim matches yet waits for the
/// claims to change (an attempt naming its peer, a new attempt) before it
/// is closed: the peer's dial can beat its own offer to this end.
pub(crate) const PARK_BUDGET: Duration = Duration::from_secs(2);

/// An inbound connection the listener authenticated for an attempt: the auth
/// stream is already past both tags.
pub(crate) struct Accepted {
    pub conn: quinn::Connection,
    pub send: SendStream,
    pub recv: RecvStream,
}

struct Waiter {
    id: u64,
    tkey: [u8; 32],
    /// This end's uid and the peer's, once known.
    me: String,
    peer: Option<String>,
    /// (this attempt's nonce, the peer's offer's), when both carry one.
    nonces: Option<(String, String)>,
    /// The inbound connection (its `stable_id`) this claim is being answered
    /// for: no other connection matches it until that one takes it or lets
    /// go (`hand_over`).
    reserved: Option<usize>,
    tx: tokio::sync::oneshot::Sender<Accepted>,
}

impl Waiter {
    /// The devices (and attempts) the dialer's tag must name: the peer
    /// dialing, this end accepting.
    fn ids(&self) -> Option<LinkIds<'_>> {
        Some(LinkIds {
            dialer: self.peer.as_deref()?,
            acceptor: &self.me,
            nonces: self.nonces.as_ref().map(|(mine, peer)| (peer.as_str(), mine.as_str())),
        })
    }
}

#[derive(Default)]
struct Waiters {
    next: u64,
    list: Vec<Waiter>,
}

impl Waiters {
    /// The one claim whose key, devices and attempts produced the dialer's
    /// `tag`, reserved for connection `conn` (a claim reserved for another
    /// matches nothing): its id and this end's answer to write.
    fn reserve(&mut self, km: &[u8; 32], tag: &[u8; 32], conn: usize) -> Option<(u64, [u8; 32])> {
        let claims: Vec<Claim<'_>> = self
            .list
            .iter()
            .map(|x| Claim { tkey: &x.tkey, ids: if x.reserved.is_some() { None } else { x.ids() } })
            .collect();
        let hit = pick(&claims, km, tag)?;
        drop(claims);
        let x = &mut self.list[hit];
        let answer = super::auth_tag_bound(&x.tkey, km, "acceptor", x.ids()?);
        x.reserved = Some(conn);
        Some((x.id, answer))
    }

    /// Name claim `id`'s devices and attempts. A change drops its
    /// reservation: the connection being answered was matched (and answered)
    /// under the old names, so it must not be handed over under the new ones
    /// (`take` then fails and `hand_over` closes it); the claim is free for a
    /// dial that names the new ones.
    fn name(&mut self, id: u64, me: &str, peer: &str, nonces: Option<(&str, &str)>) {
        let Some(x) = self.list.iter_mut().find(|x| x.id == id) else { return };
        let nonces = nonces.map(|(m, p)| (m.to_string(), p.to_string()));
        if x.me != me || x.peer.as_deref() != Some(peer) || x.nonces != nonces {
            x.reserved = None;
        }
        x.me = me.to_string();
        x.peer = Some(peer.to_string());
        x.nonces = nonces;
    }

    /// Give claim `id` back, when `conn` holds it.
    fn release(&mut self, id: u64, conn: usize) {
        if let Some(x) = self.list.iter_mut().find(|x| x.id == id && x.reserved == Some(conn)) {
            x.reserved = None;
        }
    }

    /// Take claim `id`, when `conn` holds it (it may have been withdrawn).
    fn take(&mut self, id: u64, conn: usize) -> Option<Waiter> {
        let i = self.list.iter().position(|x| x.id == id && x.reserved == Some(conn))?;
        Some(self.list.remove(i))
    }
}

/// The daemon's direct listener. Dropping it stops its accept loop; links
/// that ride its endpoint keep it open until they end.
pub struct DirectListener {
    ep: Endpoint,
    port: DirectPort,
    waiters: Arc<Mutex<Waiters>>,
    /// Woken whenever a claim is added or names its peer, so a parked
    /// inbound connection looks again (`hand_over`).
    changed: Arc<tokio::sync::Notify>,
    alive: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for DirectListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An attempt's claim on the listener's inbound connection from its peer.
/// Dropping it withdraws the claim.
pub struct Expect {
    id: u64,
    listener: Arc<DirectListener>,
    rx: Option<tokio::sync::oneshot::Receiver<Accepted>>,
}

impl Drop for Expect {
    fn drop(&mut self) {
        let mut w = self.listener.waiters.lock().unwrap_or_else(|p| p.into_inner());
        w.list.retain(|x| x.id != self.id);
        drop(w);
        // A connection parked as ambiguous may match the claim left behind.
        self.listener.changed.notify_waiters();
    }
}

/// A handle that withdraws an [`Expect`]'s claim while the race holding the
/// `Expect` is still running: a retired attempt must not keep a claim that
/// is identical to its successor's, or neither ever matches (`pick` refuses
/// two). Holds the listener weakly: a dead listener is not kept alive by it.
#[derive(Clone)]
pub struct ClaimHandle {
    id: u64,
    listener: std::sync::Weak<DirectListener>,
}

impl ClaimHandle {
    /// Withdraw the claim now. Idempotent.
    pub fn withdraw(&self) {
        if let Some(l) = self.listener.upgrade() {
            let mut w = l.waiters.lock().unwrap_or_else(|p| p.into_inner());
            w.list.retain(|x| x.id != self.id);
            drop(w);
            l.changed.notify_waiters();
        }
    }

    /// Name the link's devices and attempts anew (`Expect::expect_peer`):
    /// the peer sent a newer offer while this attempt's race runs, with
    /// another nonce. No-op once the claim is gone.
    pub fn rekey(&self, me: &str, peer: &str, nonces: Option<(&str, &str)>) {
        if let Some(l) = self.listener.upgrade() {
            name_peer(&l, self.id, me, peer, nonces);
        }
    }

    /// The attempt nonces the claim expects (this attempt's, the peer's),
    /// when it is registered and binds them. Diagnostics and tests.
    pub fn expected_nonces(&self) -> Option<(String, String)> {
        let l = self.listener.upgrade()?;
        let w = l.waiters.lock().unwrap_or_else(|p| p.into_inner());
        w.list.iter().find(|x| x.id == self.id)?.nonces.clone()
    }

    /// Whether the claim is still registered (not taken, dropped or withdrawn).
    pub fn is_registered(&self) -> bool {
        self.listener.upgrade().is_some_and(|l| {
            l.waiters.lock().unwrap_or_else(|p| p.into_inner()).list.iter().any(|x| x.id == self.id)
        })
    }
}

impl Expect {
    /// The listener this claim is on.
    pub fn listener(&self) -> &Arc<DirectListener> {
        &self.listener
    }

    /// A handle that can withdraw this claim from elsewhere.
    pub fn handle(&self) -> ClaimHandle {
        ClaimHandle { id: self.id, listener: Arc::downgrade(&self.listener) }
    }

    /// Name the link's two devices (this end's uid, the peer's) and, when
    /// both offers carried one, the two attempts' nonces (this attempt's, the
    /// peer's): until the peer is named nothing verifies against this claim.
    pub fn expect_peer(&self, me: &str, peer: &str, nonces: Option<(&str, &str)>) {
        name_peer(&self.listener, self.id, me, peer, nonces);
    }

    /// [`Expect::expect_peer`], unless the claim already names its peer: the
    /// race names it only when the caller did not (a daemon names it, and
    /// re-keys it, before and while its race runs; the race must not undo a
    /// re-key it never saw).
    pub fn expect_peer_if_unnamed(&self, me: &str, peer: &str, nonces: Option<(&str, &str)>) {
        let named = {
            let w = self.listener.waiters.lock().unwrap_or_else(|p| p.into_inner());
            w.list.iter().find(|x| x.id == self.id).is_some_and(|x| x.peer.is_some())
        };
        if !named {
            self.expect_peer(me, peer, nonces);
        }
    }

    /// The inbound connection matched to this attempt. Pends forever once
    /// taken or when the listener is gone (the race's budget ends it).
    pub(crate) async fn accepted(&mut self) -> Result<Accepted> {
        match self.rx.take() {
            Some(rx) => rx.await.map_err(|_| anyhow!("direct listener closed")),
            None => std::future::pending().await,
        }
    }
}

impl DirectListener {
    /// Bind the listener on `wanted` ([`port::choose`]: an ephemeral port
    /// when `wanted` is taken) and start accepting. Needs a tokio runtime.
    pub fn bind(wanted: u16) -> Result<Arc<Self>> {
        let (ep, port) = port::choose(wanted, |p| {
            super::handshake::bind_endpoint_on(p).map_err(|e| std::io::Error::other(format!("{e:#}")))
        })
        .context("bind the direct listener")?;
        let waiters = Arc::new(Mutex::new(Waiters::default()));
        let changed = Arc::new(tokio::sync::Notify::new());
        let alive = Arc::new(AtomicBool::new(true));
        let task = tokio::spawn(accept_loop(ep.clone(), waiters.clone(), changed.clone(), alive.clone()));
        Ok(Arc::new(DirectListener { ep, port, waiters, changed, alive, task }))
    }

    /// The port asked for and the port held.
    pub fn port(&self) -> DirectPort {
        self.port
    }

    /// The endpoint every direct attempt of this daemon dials from.
    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    /// How many claims are registered now (diagnostics and tests).
    pub fn claims(&self) -> usize {
        self.waiters.lock().unwrap_or_else(|p| p.into_inner()).list.len()
    }

    /// Whether its accept loop still runs (its endpoint has not ended).
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Claim the inbound connection authenticated under `secret`'s key from
    /// device `peer` to this device `me` (uids; `peer` may be named later,
    /// [`Expect::expect_peer`]).
    pub fn expect(self: &Arc<Self>, secret: &str, me: &str, peer: Option<&str>) -> Expect {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut w = self.waiters.lock().unwrap_or_else(|p| p.into_inner());
        w.next += 1;
        let id = w.next;
        w.list.push(Waiter {
            id,
            tkey: super::transport_key(secret),
            me: me.to_string(),
            peer: peer.map(str::to_string),
            nonces: None,
            reserved: None,
            tx,
        });
        drop(w);
        self.changed.notify_waiters();
        Expect { id, listener: self.clone(), rx: Some(rx) }
    }
}

/// Set claim `id`'s devices and attempt nonces, and wake the parked
/// connections to look again.
fn name_peer(l: &DirectListener, id: u64, me: &str, peer: &str, nonces: Option<(&str, &str)>) {
    l.waiters.lock().unwrap_or_else(|p| p.into_inner()).name(id, me, peer, nonces);
    l.changed.notify_waiters();
}

/// Start this engine's direct listener on the port the `direct-port` setting
/// decides ([`port::wanted`], [`port::choose`]), once: a second call keeps
/// the running one. Only a daemon starts one; a one-shot command's attempts
/// bind their own ephemeral ports and leave the daemon's port alone. Returns
/// the port asked for and held, for the caller to say so when they differ
/// ([`port::fallback_note`]); `None` for an engine whose direct path is
/// simulated, which binds no socket.
pub fn start(context: &crate::TransportContext) -> Result<Option<DirectPort>> {
    #[cfg(feature = "sim")]
    if context.direct_backend().is_some() {
        return Ok(None);
    }
    if let Some(l) = live(context) {
        return Ok(Some(l.port()));
    }
    let wanted = port::wanted(context.setting(port::SETTING, None).as_deref());
    let l = DirectListener::bind(wanted)?;
    let p = l.port();
    context.set_direct_listener(l);
    Ok(Some(p))
}

/// The engine's running direct listener, or `None` when it runs none. A
/// listener whose endpoint ended is replaced here by a fresh one on the
/// port it asked for (an ephemeral one while the old socket is still held),
/// said once in the log; if that bind fails too, `None`, and attempts bind
/// their own ports until a later call binds again.
pub fn live(context: &crate::TransportContext) -> Option<Arc<DirectListener>> {
    let l = context.direct_listener()?;
    if l.is_alive() {
        return Some(l);
    }
    let wanted = l.port().wanted;
    drop(l);
    match DirectListener::bind(wanted) {
        Ok(fresh) => {
            crate::hooks::say(&format!(
                "tunlion: the direct listener stopped; direct connections now use UDP {}",
                fresh.port().port
            ));
            context.set_direct_listener(fresh.clone());
            Some(fresh)
        }
        Err(e) => {
            crate::hooks::debug(&format!("tunlion: the direct listener stopped and could not be bound again: {e:#}"));
            None
        }
    }
}

/// Whether `port` (an attempt's advertised port) is this engine's fixed
/// direct port: its live listener's, not a fallback. What a transport-offer
/// says as `port_fixed`.
pub fn port_fixed(context: &crate::TransportContext, port: u16) -> bool {
    context.direct_listener().is_some_and(|l| l.is_alive() && !l.port().fell_back() && l.port().port == port)
}

/// One registered attempt as [`pick`] sees it: its key, and the link's two
/// devices when the peer's is known.
struct Claim<'a> {
    tkey: &'a [u8; 32],
    /// What the dialer's tag must name (`Waiter::ids`); `None` until the
    /// attempt names its peer.
    ids: Option<LinkIds<'a>>,
}

/// Which registered attempt an inbound connection is for: the one whose key
/// and pair of devices produced the dialer's `tag` (the dialer being the
/// attempt's peer, the acceptor this end). `None` when none did, or more
/// than one (two live attempts to one device under one secret), never a
/// guess. Every claim is tried, so the time taken does not say which
/// matched. Pure.
fn pick(claims: &[Claim<'_>], km: &[u8; 32], tag: &[u8; 32]) -> Option<usize> {
    let mut hits = Vec::new();
    for (i, c) in claims.iter().enumerate() {
        let Some(ids) = c.ids else { continue };
        if super::ct_eq(&super::auth_tag_bound(c.tkey, km, "dialer", ids), tag) {
            hits.push(i);
        }
    }
    match hits.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

/// A slot of the per-source count, given back when the connection is done.
struct SourceSlot {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl SourceSlot {
    fn take(counts: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) -> Option<SourceSlot> {
        let mut m = counts.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= MAX_PER_SOURCE {
            return None;
        }
        *n += 1;
        Some(SourceSlot { counts: counts.clone(), ip })
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut m = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

async fn accept_loop(
    ep: Endpoint,
    waiters: Arc<Mutex<Waiters>>,
    changed: Arc<tokio::sync::Notify>,
    alive: Arc<AtomicBool>,
) {
    let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_ACCEPTS));
    let sources: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::default();
    while let Some(incoming) = ep.accept().await {
        // An address QUIC has not validated may be spoofed: a Retry makes it
        // prove it receives at that address before it may take a slot.
        if !incoming.remote_address_validated() {
            if incoming.may_retry() {
                let _ = incoming.retry();
            } else {
                incoming.refuse();
            }
            continue;
        }
        let Some(slot) = SourceSlot::take(&sources, incoming.remote_address().ip().to_canonical()) else {
            incoming.refuse();
            continue;
        };
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let waiters = waiters.clone();
        let changed = changed.clone();
        tokio::spawn(async move {
            let _held = (permit, slot);
            let r = async {
                let conn = tokio::time::timeout(HANDSHAKE_BUDGET, incoming)
                    .await
                    .map_err(|_| anyhow!("no QUIC handshake in time"))?
                    .map_err(|e| super::handshake_error(e, "direct listener handshake"))?;
                hand_over(conn, &waiters, &changed).await
            }
            .await;
            if let Err(e) = r {
                crate::hooks::trace(&format!("tunlion: direct listener: {e:#}"));
            }
        });
    }
    // The endpoint ended: `live` binds a new listener for the next attempt.
    alive.store(false, Ordering::Release);
    crate::hooks::debug("tunlion: the direct listener's endpoint ended");
}

/// Read the dialer's tag (within [`TAG_BUDGET`]), find its attempt, answer,
/// and hand the connection over. When no claim matches yet, wait up to
/// [`PARK_BUDGET`] for the claims to change and look again; close it when
/// none does, and stop at once when the dialer gives up (the connection
/// closes). The matching claim is taken only once this end's answer is
/// written, so a connection that dies meanwhile leaves the claim to the next.
async fn hand_over(conn: quinn::Connection, waiters: &Mutex<Waiters>, changed: &tokio::sync::Notify) -> Result<()> {
    let km = super::keying_material(&conn)?;
    let read = async {
        let (send, mut recv) = conn.accept_bi().await.context("accept auth stream")?;
        let mut tag = [0u8; 32];
        recv.read_exact(&mut tag).await.context("read auth tag")?;
        Ok::<_, anyhow::Error>((send, recv, tag))
    };
    let (mut send, recv, tag) = match tokio::time::timeout(TAG_BUDGET, read).await {
        Ok(r) => r?,
        Err(_) => {
            conn.close(quinn::VarInt::from_u32(0x4e41), b"no tag");
            return Err(anyhow!("an inbound connection from {} sent no tag in time", conn.remote_address()));
        }
    };
    // The claim that matches, reserved for this connection under the lock
    // (a parallel dial to the same claim then matches nothing), but not yet
    // taken: (its id, this end's answer to write).
    let me = conn.stable_id();
    let find = || waiters.lock().unwrap_or_else(|p| p.into_inner()).reserve(&km, &tag, me);
    // Give a reserved claim back (the answer could not be written, or the
    // connection closed) and wake the parked ones.
    let release = |id: u64| {
        waiters.lock().unwrap_or_else(|p| p.into_inner()).release(id, me);
        changed.notify_waiters();
    };
    let parked_until = tokio::time::Instant::now() + PARK_BUDGET;
    let (id, answer) = loop {
        // Armed before the look, so a change between the two is not missed.
        let next = changed.notified();
        tokio::pin!(next);
        next.as_mut().enable();
        if let Some(found) = find() {
            break found;
        }
        tokio::select! {
            _ = conn.closed() => {
                return Err(anyhow!("a parked connection from {} closed before a claim matched it", conn.remote_address()));
            }
            r = tokio::time::timeout_at(parked_until, next) => {
                if r.is_err() {
                    conn.close(quinn::VarInt::from_u32(0x4e41), b"no attempt");
                    return Err(anyhow!("DIRECT-AUTH-FAIL: no direct attempt here matches the dialer from {}", conn.remote_address()));
                }
            }
        }
    };
    let written = tokio::select! {
        r = send.write_all(&answer) => r.map_err(anyhow::Error::from),
        _ = conn.closed() => Err(anyhow!("the connection closed")),
    };
    if let Err(e) = written {
        release(id);
        return Err(e.context("write auth tag"));
    }
    // Answered: now take the claim, if it is still there (it may have been
    // withdrawn while the answer was written).
    let waiter = waiters.lock().unwrap_or_else(|p| p.into_inner()).take(id, me);
    let Some(waiter) = waiter else {
        conn.close(quinn::VarInt::from_u32(0x4e41), b"attempt ended");
        return Err(anyhow!("the attempt for {} ended while it was answered", conn.remote_address()));
    };
    if let Err(back) = waiter.tx.send(Accepted { conn, send, recv }) {
        back.conn.close(quinn::VarInt::from_u32(0x4e41), b"attempt ended");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Every await on a socket here is bounded (see the note atop
    //! `direct/tests.rs`): a hang names nothing.
    use super::*;
    use std::sync::atomic::AtomicBool;

    const BOUND: Duration = Duration::from_secs(30);

    /// A UDP port free right now.
    fn free_port() -> u16 {
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port()
    }

    /// An engine whose `direct-port` setting is `port`.
    fn context_with_port(port: u16) -> crate::TransportContext {
        crate::TransportContext::new(
            None,
            move |k: &str, _: Option<&str>| (k == port::SETTING).then(|| port.to_string()),
            |_: Option<&str>| String::new(),
        )
    }

    fn real(a: &super::super::AttemptEndpoint) -> Endpoint {
        #[cfg(not(feature = "sim"))]
        let ep = a.endpoint.clone();
        #[cfg(feature = "sim")]
        let ep = match &a.endpoint {
            super::super::BoundEndpoint::Real(ep) => ep.clone(),
            super::super::BoundEndpoint::Sim { .. } => panic!("no sim backend here"),
        };
        ep
    }

    fn attempt(ctx: &crate::TransportContext, secret: &str, me: &str, peer: &str) -> super::super::AttemptEndpoint {
        super::super::bind_endpoint_with_context(ctx, secret, me, Some(peer)).unwrap()
    }

    /// One end of a signaled race, as a daemon runs it (`race_connect_legs`).
    #[allow(clippy::too_many_arguments)]
    async fn race(
        ctx: crate::TransportContext,
        a: super::super::AttemptEndpoint,
        cands: Vec<String>,
        secret: &'static str,
        me: &'static str,
        them: &'static str,
    ) -> Option<(super::super::UnreadTransport, &'static str)> {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        super::super::race_connect_legs(
            &ctx,
            a.endpoint,
            a.inbound,
            None,
            cands,
            secret,
            format!("sid-{them}"),
            crate::net::AttemptId::next(),
            format!("uid-{me}"),
            format!("uid-{them}"),
            format!("sid-{me}"),
            tx,
            "direct-quic",
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            super::super::RefusalSlot::default(),
            Vec::new(),
        )
        .await
    }

    /// The guard: while the setting names a port, a daemon's direct attempts
    /// listen on and advertise that port, never a port of their own (port 0).
    #[tokio::test]
    async fn a_daemon_attempt_never_binds_its_own_port_while_the_setting_names_one() {
        let want = free_port();
        let ctx = context_with_port(want);
        let held = start(&ctx).expect("the listener starts").expect("a real engine");
        assert_eq!(held, DirectPort { port: want, wanted: want });
        assert_eq!(start(&ctx).unwrap(), Some(held), "a second start keeps the running listener");
        assert!(port_fixed(&ctx, want));
        for i in 0..3 {
            let a = attempt(&ctx, &format!("secret-{i}"), "uid-me", "uid-peer");
            assert_eq!(a.port, want, "attempt {i} advertises the fixed port");
            assert_eq!(real(&a).local_addr().unwrap().port(), want, "attempt {i} dials and listens on the fixed port");
            assert!(a.inbound.is_some(), "attempt {i} is reached through the listener");
        }
    }

    /// Without a listener (a one-shot command) an attempt binds its own.
    #[tokio::test]
    async fn a_one_shot_attempt_binds_its_own_port() {
        let ctx = crate::TransportContext::default();
        let a = attempt(&ctx, "s", "uid-me", "uid-peer");
        assert!(a.inbound.is_none());
        assert_eq!(real(&a).local_addr().unwrap().port(), a.port);
        assert_ne!(a.port, 0);
        assert!(!port_fixed(&ctx, a.port));
    }

    /// A port another program holds: the listener takes an ephemeral port,
    /// the daemon still starts, the note says which, and offers do not call
    /// the random port fixed.
    #[tokio::test]
    async fn a_taken_port_falls_back_and_the_daemon_still_starts() {
        let holder = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let taken = holder.local_addr().unwrap().port();
        let ctx = context_with_port(taken);
        let held = start(&ctx).expect("the listener starts anyway").expect("a real engine");
        assert!(held.fell_back());
        assert_eq!(held.wanted, taken);
        assert_ne!(held.port, 0);
        assert!(port::fallback_note(&held).unwrap().contains(&format!("UDP {taken}")));
        let a = attempt(&ctx, "s", "uid-me", "uid-peer");
        assert_eq!(a.port, held.port, "attempts advertise the port really held");
        assert!(!port_fixed(&ctx, a.port), "a fallback port is not called fixed");
    }

    /// Two daemons, each on its fixed port, race each other: each end's
    /// dial arrives on the other's listener, is matched to its attempt, and
    /// both ends get the link.
    #[tokio::test]
    async fn two_daemons_link_through_their_listeners() {
        let run = async {
            let (pa, pb) = (free_port(), free_port());
            let (ca, cb) = (context_with_port(pa), context_with_port(pb));
            start(&ca).unwrap();
            start(&cb).unwrap();
            let secret = "pair-secret-for-the-listener-test";
            let aa = attempt(&ca, secret, "uid-a", "uid-b");
            let ab = attempt(&cb, secret, "uid-b", "uid-a");
            // Another attempt on A's listener under another key: not taken.
            let _other = attempt(&ca, "another-secret", "uid-a", "uid-c");
            let (wa, wb) = tokio::join!(
                race(ca.clone(), aa, vec![format!("127.0.0.1:{pb}")], secret, "a", "b"),
                race(cb.clone(), ab, vec![format!("127.0.0.1:{pa}")], secret, "b", "a"),
            );
            let (wa, wb) = (wa.expect("A linked"), wb.expect("B linked"));
            assert_eq!((wa.1, wb.1), ("direct-quic", "direct-quic"));
            assert_eq!(wa.0.transport().remote_addr().expect("A's remote").port(), pb, "A's link is to B's fixed port");
            assert_eq!(wb.0.transport().remote_addr().expect("B's remote").port(), pa, "B's link is to A's fixed port");
            assert_eq!(ca.direct_listener().unwrap().endpoint().local_addr().unwrap().port(), pa, "the listener stays open");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("two daemons linked within 60s");
    }

    /// Review finding 1: siblings A and B share the fleet secret and one NAT
    /// (one source address). The VPS has an attempt for A only; B dials it
    /// first. B's connection must never be handed to A's attempt: the tags
    /// name both devices, so B's verifies against no attempt here.
    #[tokio::test]
    async fn a_siblings_dial_is_never_handed_to_another_siblings_attempt() {
        let run = async {
            let pv = free_port();
            let (vps, cb) = (context_with_port(pv), context_with_port(free_port()));
            start(&vps).unwrap();
            start(&cb).unwrap();
            let fleet = "the-fleet-rendezvous-secret";
            // The VPS's attempt for A: A has not dialed, so it only accepts.
            let for_a = attempt(&vps, fleet, "uid-vps", "uid-a");
            let from_b = attempt(&cb, fleet, "uid-b", "uid-vps");
            let (at_vps, at_b) = tokio::join!(
                race(vps.clone(), for_a, Vec::new(), fleet, "vps", "a"),
                race(cb.clone(), from_b, vec![format!("127.0.0.1:{pv}")], fleet, "b", "vps"),
            );
            assert!(at_vps.is_none(), "B's dial was installed as the VPS's link to A");
            assert!(at_b.is_none(), "B linked to an attempt that was never for it");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("both races end within 60s");
    }

    /// A claim whose key matches but whose devices do not, or two claims
    /// that both match, take nothing.
    #[test]
    fn only_the_one_claim_for_that_device_pair_matches() {
        let key = super::super::transport_key("fleet");
        let km = [7u8; 32];
        let from_b = super::super::auth_tag_bound(&key, &km, "dialer", LinkIds { dialer: "uid-b", acceptor: "uid-vps", nonces: None });
        let claim = |peer: &'static str| Claim {
            tkey: &key,
            ids: Some(LinkIds { dialer: peer, acceptor: "uid-vps", nonces: None }),
        };
        assert_eq!(pick(&[claim("uid-a")], &km, &from_b), None, "A's claim never takes B's dial");
        assert_eq!(pick(&[claim("uid-a"), claim("uid-b")], &km, &from_b), Some(1));
        assert_eq!(pick(&[claim("uid-b"), claim("uid-b")], &km, &from_b), None, "two live claims: refused, not guessed");
        let unnamed = Claim { tkey: &key, ids: None };
        assert_eq!(pick(&[unnamed], &km, &from_b), None, "a claim with no peer named yet takes nothing");
        let unbound = super::super::auth_tag(&key, &km, "dialer");
        assert_eq!(pick(&[claim("uid-b")], &km, &unbound), None, "an unbound tag (filament-direct/3) never matches");
        let reflected = super::super::auth_tag_bound(&key, &km, "acceptor", LinkIds { dialer: "uid-b", acceptor: "uid-vps", nonces: None });
        assert_eq!(pick(&[claim("uid-b")], &km, &reflected), None, "an acceptor's tag is never taken for a dialer's");
    }

    /// Review finding 2: handshakes that never send a tag hold at most
    /// `MAX_PER_SOURCE` slots per source, so a dial from another source
    /// still gets in at once; and each is dropped after `TAG_BUDGET`.
    #[tokio::test]
    async fn tagless_handshakes_from_one_source_do_not_lock_out_the_rest() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            // A flood of handshakes from 127.0.0.1 that never send a tag.
            let mut flood = Vec::new();
            let mut held = Vec::new();
            for _ in 0..MAX_INFLIGHT_ACCEPTS {
                let mut ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                ep.set_default_client_config(super::super::client_config().unwrap());
                let connecting = ep.connect(target, "filament-direct").unwrap();
                if let Ok(Ok(c)) = tokio::time::timeout(Duration::from_millis(1500), connecting).await {
                    held.push(c);
                }
                flood.push(ep);
            }
            assert!(held.len() <= MAX_PER_SOURCE, "{} tagless handshakes from one source were let in", held.len());
            // A legitimate dial from another source address authenticates now.
            let me = attempt(&vps, "pair", "uid-vps", "uid-peer");
            let mut ep = Endpoint::client("127.0.0.2:0".parse().unwrap()).expect("127.0.0.2 is loopback on Linux");
            ep.set_default_client_config(super::super::client_config().unwrap());
            let t0 = std::time::Instant::now();
            let conn = ep.connect(target, "filament-direct").unwrap().await.expect("handshake with the listener");
            let key = super::super::transport_key("pair");
            let ids = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: None };
            super::super::authenticate_bound(&conn, &key, true, Some(ids)).await.expect("the legitimate dial is answered");
            assert!(t0.elapsed() < TAG_BUDGET, "it waited for the flood's tag budget: {:?}", t0.elapsed());
            drop(me);
            drop(held);
            drop(flood);
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// Review finding 3: when the listener's endpoint ends, the next attempt
    /// gets a fresh live listener, not the dead one, and links through it.
    #[tokio::test]
    async fn a_dead_listener_is_replaced_for_the_next_attempt() {
        let run = async {
            let (pa, pb) = (free_port(), free_port());
            let (ca, cb) = (context_with_port(pa), context_with_port(pb));
            start(&ca).unwrap();
            start(&cb).unwrap();
            let dead = ca.direct_listener().unwrap();
            dead.endpoint().close(0u32.into(), b"test: the socket died");
            while dead.is_alive() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(dead);
            let secret = "pair-after-the-listener-died";
            let aa = attempt(&ca, secret, "uid-a", "uid-b");
            let fresh = ca.direct_listener().unwrap();
            assert!(fresh.is_alive(), "the attempt got a live listener");
            let pa2 = aa.port;
            assert_eq!(fresh.port().port, pa2);
            let ab = attempt(&cb, secret, "uid-b", "uid-a");
            let (wa, wb) = tokio::join!(
                race(ca.clone(), aa, vec![format!("127.0.0.1:{pb}")], secret, "a", "b"),
                race(cb.clone(), ab, vec![format!("127.0.0.1:{pa2}")], secret, "b", "a"),
            );
            assert!(wa.is_some() && wb.is_some(), "the two daemons link through the new listener");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// A client endpoint bound at `ip` that trusts any certificate.
    fn client_at(ip: &str) -> Endpoint {
        let mut ep = Endpoint::client(format!("{ip}:0").parse().unwrap()).expect("loopback address");
        ep.set_default_client_config(super::super::client_config().unwrap());
        ep
    }

    /// Dial `target` as device `peer` to device `me` under `secret`, and
    /// authenticate as the dialer.
    async fn dial_as(ep: &Endpoint, target: std::net::SocketAddr, secret: &str, peer: &str, me: &str) -> Result<()> {
        dial_with(ep, target, secret, LinkIds { dialer: peer, acceptor: me, nonces: None }).await.map(|_| ())
    }

    /// Dial `target` and authenticate as the dialer naming `ids`; the
    /// connection, once answered.
    async fn dial_with(ep: &Endpoint, target: std::net::SocketAddr, secret: &str, ids: LinkIds<'_>) -> Result<quinn::Connection> {
        let conn = ep.connect(target, "filament-direct")?.await?;
        let key = super::super::transport_key(secret);
        super::super::authenticate_bound(&conn, &key, true, Some(ids)).await?;
        Ok(conn)
    }

    /// Second review finding 2: Initials from spoofed source addresses (here
    /// replayed from 80 loopback addresses that never answer) get a Retry and
    /// take no slot, so a real dial right after them is answered at once.
    #[tokio::test]
    async fn spoofed_initials_take_no_slot() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            // Capture 80 real Initials (each its own connection ID): more than
            // the accept slots, since not every replay becomes a connection.
            let trap = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let trap_addr = trap.local_addr().unwrap();
            let mut initials = Vec::new();
            let mut clients = Vec::new();
            for _ in 0..80 {
                let ep = client_at("127.0.0.1");
                let _pending = ep.connect(trap_addr, "filament-direct").unwrap();
                let mut buf = vec![0u8; 2048];
                let (n, _) = tokio::time::timeout(BOUND, trap.recv_from(&mut buf)).await.expect("an Initial").unwrap();
                buf.truncate(n);
                initials.push(buf);
                clients.push((ep, _pending));
            }
            // Replay each from another source address that never answers.
            let mut spoofers = Vec::new();
            for (i, initial) in initials.iter().enumerate() {
                let s = tokio::net::UdpSocket::bind(format!("127.0.0.{}:0", i + 2)).await.expect("127/8 is loopback on Linux");
                s.send_to(initial, target).await.unwrap();
                spoofers.push(s);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _claim = vps.direct_listener().unwrap().expect("pair", "uid-vps", Some("uid-peer"));
            let t0 = std::time::Instant::now();
            let ep = client_at("127.0.0.1");
            tokio::time::timeout(Duration::from_secs(3), dial_as(&ep, target, "pair", "uid-peer", "uid-vps"))
                .await
                .expect("the real dial was shut out by spoofed Initials")
                .expect("the real dial is answered");
            assert!(t0.elapsed() < Duration::from_secs(3));
            drop((clients, spoofers));
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// Second review finding 3: a withdrawn claim no longer stands beside an
    /// identical successor, which then gets the dial.
    #[tokio::test]
    async fn a_withdrawn_claim_leaves_its_successor_alone() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            let l = vps.direct_listener().unwrap();
            let old = l.expect("pair", "uid-vps", Some("uid-peer"));
            let mut new = l.expect("pair", "uid-vps", Some("uid-peer"));
            let h = old.handle();
            assert!(h.is_registered());
            h.withdraw();
            assert!(!h.is_registered(), "the withdrawn claim is gone");
            assert_eq!(l.claims(), 1);
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            let ep = client_at("127.0.0.1");
            let (dialed, got) = tokio::join!(
                dial_as(&ep, target, "pair", "uid-peer", "uid-vps"),
                tokio::time::timeout(BOUND, new.accepted()),
            );
            dialed.expect("the dial is answered");
            got.expect("in time").expect("the successor got the connection");
            drop(old);
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// Second review finding 4: a dial that arrives before its attempt named
    /// the peer waits for the claim to name it instead of being closed.
    #[tokio::test]
    async fn a_dial_before_the_peer_is_named_waits_for_it() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            let mut claim = vps.direct_listener().unwrap().expect("pair", "uid-vps", None);
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            let ep = client_at("127.0.0.1");
            let dial = dial_as(&ep, target, "pair", "uid-peer", "uid-vps");
            let name_later = async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                claim.expect_peer("uid-vps", "uid-peer", None);
                tokio::time::timeout(BOUND, claim.accepted()).await
            };
            let (dialed, got) = tokio::join!(dial, name_later);
            dialed.expect("the early dial is answered once the peer is named");
            got.expect("in time").expect("the attempt got the early dial");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// Final review (1): a dialer that gives up while parked is dropped at
    /// once, and the claim it would have matched stays for the next dial.
    #[tokio::test]
    async fn a_dialer_that_gave_up_while_parked_takes_no_claim() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            let l = vps.direct_listener().unwrap();
            let mut claim = l.expect("pair", "uid-vps", None);
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            // The dialer sends its tag, is parked (the peer is not named yet),
            // and gives up.
            let quitter = client_at("127.0.0.1");
            let conn = quitter.connect(target, "filament-direct").unwrap().await.unwrap();
            let key = super::super::transport_key("pair");
            let (mut send, _recv) = conn.open_bi().await.unwrap();
            let ids = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: None };
            send.write_all(&super::super::auth_tag_bound(&key, &conn_km(&conn), "dialer", ids)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            conn.close(0u32.into(), b"gave up");
            drop(conn);
            tokio::time::sleep(Duration::from_millis(300)).await;
            claim.expect_peer("uid-vps", "uid-peer", None);
            assert_eq!(l.claims(), 1, "the quitter's connection took the claim");
            // The next dial gets it.
            let ep = client_at("127.0.0.1");
            let (dialed, got) = tokio::join!(
                dial_as(&ep, target, "pair", "uid-peer", "uid-vps"),
                tokio::time::timeout(BOUND, claim.accepted()),
            );
            dialed.expect("the next dial is answered");
            got.expect("in time").expect("the claim got the next dial, not an error");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    fn conn_km(conn: &quinn::Connection) -> [u8; 32] {
        super::super::keying_material(conn).unwrap()
    }

    /// Final review (2): the tags bind both attempts' nonces, so a dial from
    /// the peer's earlier attempt never matches this attempt's claim, while
    /// one naming the current two does.
    #[tokio::test]
    async fn a_dial_from_another_attempt_never_matches() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            let l = vps.direct_listener().unwrap();
            let mut claim = l.expect("pair", "uid-vps", None);
            claim.expect_peer("uid-vps", "uid-peer", Some(("vps-new", "peer-new")));
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            let old = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: Some(("peer-old", "vps-new")) };
            let ep = client_at("127.0.0.1");
            assert!(dial_with(&ep, target, "pair", old).await.is_err(), "the peer's earlier attempt was answered");
            let none = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: None };
            assert!(dial_with(&ep, target, "pair", none).await.is_err(), "a dial naming no attempts was answered");
            let now = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: Some(("peer-new", "vps-new")) };
            let (dialed, got) = tokio::join!(dial_with(&ep, target, "pair", now), tokio::time::timeout(BOUND, claim.accepted()));
            dialed.expect("the current attempt's dial is answered");
            got.expect("in time").expect("the claim got it");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// Final review (3): a dial parked as ambiguous (two identical claims) is
    /// looked at again when one claim is withdrawn, or dropped, and goes to
    /// the one left.
    #[tokio::test]
    async fn an_ambiguous_dial_is_matched_when_a_claim_goes() {
        for by_drop in [false, true] {
            let run = async {
                let pv = free_port();
                let vps = context_with_port(pv);
                start(&vps).unwrap();
                let l = vps.direct_listener().unwrap();
                let first = l.expect("pair", "uid-vps", Some("uid-peer"));
                let mut second = l.expect("pair", "uid-vps", Some("uid-peer"));
                let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
                let ep = client_at("127.0.0.1");
                let resolve = async {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let kept = if by_drop {
                        drop(first);
                        None
                    } else {
                        first.handle().withdraw();
                        Some(first)
                    };
                    let got = tokio::time::timeout(BOUND, second.accepted()).await;
                    drop(kept);
                    got
                };
                let (dialed, got) = tokio::join!(dial_as(&ep, target, "pair", "uid-peer", "uid-vps"), resolve);
                dialed.expect("the parked dial is answered once one claim goes");
                got.expect("in time").expect("the claim left got it");
            };
            tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
        }
    }

    /// Last review H2: two dials racing for one claim (a device dialing over
    /// two of its addresses at once): exactly one is answered, the other is
    /// never told it authenticated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_parallel_dials_for_one_claim_get_one_answer() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            // Both dials arrive before the peer is named, park, and wake
            // together when it is: the two look for the one claim at once.
            let mut claim = vps.direct_listener().unwrap().expect("pair", "uid-vps", None);
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            let (e1, e2) = (client_at("127.0.0.1"), client_at("127.0.0.1"));
            let ids = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: None };
            let name_then_take = async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                claim.expect_peer("uid-vps", "uid-peer", None);
                tokio::time::timeout(BOUND, claim.accepted()).await
            };
            let (a, b, got) = tokio::join!(dial_with(&e1, target, "pair", ids), dial_with(&e2, target, "pair", ids), name_then_take);
            assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|x| **x).count(), 1, "both dials were answered");
            let _got = got.expect("in time").expect("the claim got one");
            let won = a.or(b).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(won.close_reason().is_none(), "the answered dial was torn down");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// Last review H2, the rule itself: a claim reserved for one connection
    /// matches no other until that one lets it go, and only the holder takes
    /// it.
    #[test]
    fn a_reserved_claim_matches_no_other_connection() {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let mut w = Waiters::default();
        w.list.push(Waiter {
            id: 1,
            tkey: super::super::transport_key("pair"),
            me: "uid-vps".into(),
            peer: Some("uid-peer".into()),
            nonces: None,
            reserved: None,
            tx,
        });
        let km = [3u8; 32];
        let ids = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: None };
        let tag = super::super::auth_tag_bound(&super::super::transport_key("pair"), &km, "dialer", ids);
        let (id, _) = w.reserve(&km, &tag, 10).expect("the first dial reserves it");
        assert!(w.reserve(&km, &tag, 11).is_none(), "a parallel dial matched a reserved claim");
        assert!(w.take(id, 11).is_none(), "a connection took a claim it does not hold");
        w.release(id, 10);
        assert!(w.reserve(&km, &tag, 11).is_some(), "a released claim is free again");
        assert!(w.take(id, 11).is_some());
        assert!(w.list.is_empty());
    }

    /// A re-key while a connection holds the claim: that connection, answered
    /// under the old nonces, is never handed over, and the claim is free for
    /// a dial from the new attempt. The same names again change nothing.
    #[test]
    fn a_rekey_drops_the_reservation_of_a_connection_answered_under_the_old_names() {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let key = super::super::transport_key("pair");
        let mut w = Waiters::default();
        w.list.push(Waiter { id: 1, tkey: key, me: String::new(), peer: None, nonces: None, reserved: None, tx });
        w.name(1, "uid-vps", "uid-peer", Some(("vps-n", "peer-1")));
        let km = [5u8; 32];
        let tag = |peer_nonce: &str| {
            let ids = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: Some((peer_nonce, "vps-n")) };
            super::super::auth_tag_bound(&key, &km, "dialer", ids)
        };
        let (id, _) = w.reserve(&km, &tag("peer-1"), 10).expect("the old attempt's dial reserves it");
        w.name(1, "uid-vps", "uid-peer", Some(("vps-n", "peer-1")));
        assert!(w.list[0].reserved == Some(10), "the same names dropped a reservation");
        w.name(1, "uid-vps", "uid-peer", Some(("vps-n", "peer-2")));
        assert!(w.take(id, 10).is_none(), "the old attempt's connection was handed over after the re-key");
        assert!(w.reserve(&km, &tag("peer-1"), 12).is_none(), "the old attempt still matches");
        assert!(w.reserve(&km, &tag("peer-2"), 11).is_some(), "the new attempt's dial cannot reserve it");
        assert!(w.take(id, 11).is_some());
    }

    /// Last review M3: a claim re-keyed to the peer's newer attempt matches
    /// a dial from that attempt and no longer one from the older.
    #[tokio::test]
    async fn a_rekeyed_claim_matches_the_newer_attempt() {
        let run = async {
            let pv = free_port();
            let vps = context_with_port(pv);
            start(&vps).unwrap();
            let mut claim = vps.direct_listener().unwrap().expect("pair", "uid-vps", None);
            claim.expect_peer("uid-vps", "uid-peer", Some(("vps-n", "peer-1")));
            let h = claim.handle();
            h.rekey("uid-vps", "uid-peer", Some(("vps-n", "peer-2")));
            assert_eq!(h.expected_nonces(), Some(("vps-n".to_string(), "peer-2".to_string())));
            let target: std::net::SocketAddr = format!("127.0.0.1:{pv}").parse().unwrap();
            let ep = client_at("127.0.0.1");
            let older = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: Some(("peer-1", "vps-n")) };
            assert!(dial_with(&ep, target, "pair", older).await.is_err(), "the older attempt was answered");
            let newer = LinkIds { dialer: "uid-peer", acceptor: "uid-vps", nonces: Some(("peer-2", "vps-n")) };
            let (dialed, got) = tokio::join!(dial_with(&ep, target, "pair", newer), tokio::time::timeout(BOUND, claim.accepted()));
            dialed.expect("the newer attempt is answered");
            got.expect("in time").expect("the claim got it");
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("within 60s");
    }

    /// An inbound connection that no attempt claims is closed, not parked.
    #[tokio::test]
    async fn an_unclaimed_dial_is_refused() {
        let want = free_port();
        let ctx = context_with_port(want);
        start(&ctx).unwrap();
        let _mine = attempt(&ctx, "mine", "uid-me", "uid-peer");
        let (dial, _) = super::super::bind_endpoint().unwrap();
        let conn = tokio::time::timeout(BOUND, async {
            dial.connect(format!("127.0.0.1:{want}").parse().unwrap(), "filament-direct").unwrap().await
        })
        .await
        .expect("handshake in time")
        .expect("QUIC handshake with the listener");
        let tkey = super::super::transport_key("not-mine");
        let ids = LinkIds { dialer: "uid-peer", acceptor: "uid-me", nonces: None };
        let r = tokio::time::timeout(BOUND, super::super::authenticate_bound(&conn, &tkey, true, Some(ids)))
            .await
            .expect("auth ends in time");
        assert!(r.is_err(), "a stranger's key is never answered");
    }
}
