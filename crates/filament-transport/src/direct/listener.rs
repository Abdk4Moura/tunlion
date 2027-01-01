//! The daemon's one direct-QUIC socket, on the port [`super::port`] decides.
//!
//! Every direct attempt of the daemon dials from this socket and is reached on
//! it, so a firewalled host opens one UDP port for direct connections and a
//! port-preserving NAT maps one port for every peer. Before it, each attempt
//! bound a fresh ephemeral port, and a peer's direct dial to a firewalled host
//! always landed on a port no rule could name.
//!
//! One socket serves many attempts, so an inbound connection is matched to
//! its attempt here instead of by the port it arrived on: each attempt
//! registers the key its pair secret derives ([`DirectListener::expect`]),
//! and the listener reads the dialer's tag (the dialer writes first, see
//! `handshake::authenticate`), finds the one registered key that produced
//! it, answers with the acceptor's tag and hands the connection to that
//! attempt's race. The wire is unchanged: a dialer cannot tell this from an
//! acceptor that knew its key in advance.
//!
//! When two registered attempts hold the same key (two fleet siblings dialed
//! at once, both under the fleet secret), the one whose peer dialed from a
//! candidate address it advertised gets it; if that does not single one out,
//! the connection is refused rather than handed to an attempt that may be
//! for another device. The other direction of the race still runs.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use quinn::{Endpoint, RecvStream, SendStream};

use super::port::{self, DirectPort};

/// How long an inbound connection has to finish its handshake and send its
/// tag before it is dropped.
const ACCEPT_AUTH_BUDGET: Duration = Duration::from_secs(10);
/// Inbound connections authenticating at once; more are refused.
const MAX_INFLIGHT_ACCEPTS: usize = 32;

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
    peer_ips: Vec<IpAddr>,
    tx: tokio::sync::oneshot::Sender<Accepted>,
}

#[derive(Default)]
struct Waiters {
    next: u64,
    list: Vec<Waiter>,
}

/// The daemon's direct listener. Dropping it stops its accept loop; links
/// that ride its endpoint keep it open until they end.
pub struct DirectListener {
    ep: Endpoint,
    port: DirectPort,
    waiters: Arc<Mutex<Waiters>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for DirectListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An attempt's claim on the listener's next inbound connection under its
/// key. Dropping it withdraws the claim.
pub struct Expect {
    id: u64,
    listener: Arc<DirectListener>,
    rx: Option<tokio::sync::oneshot::Receiver<Accepted>>,
}

impl Drop for Expect {
    fn drop(&mut self) {
        let mut w = self.listener.waiters.lock().unwrap_or_else(|p| p.into_inner());
        w.list.retain(|x| x.id != self.id);
    }
}

impl Expect {
    /// The listener this claim is on.
    pub fn listener(&self) -> &Arc<DirectListener> {
        &self.listener
    }

    /// The addresses the peer advertised (its candidates), once its offer is
    /// in: they single out this attempt when another holds the same key.
    pub fn set_peer_ips(&self, ips: Vec<IpAddr>) {
        let mut w = self.listener.waiters.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(x) = w.list.iter_mut().find(|x| x.id == self.id) {
            x.peer_ips = ips.into_iter().map(|ip| ip.to_canonical()).collect();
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
        let task = tokio::spawn(accept_loop(ep.clone(), waiters.clone()));
        Ok(Arc::new(DirectListener { ep, port, waiters, task }))
    }

    /// The port asked for and the port held.
    pub fn port(&self) -> DirectPort {
        self.port
    }

    /// The endpoint every direct attempt of this daemon dials from.
    pub fn endpoint(&self) -> &Endpoint {
        &self.ep
    }

    /// Claim the next inbound connection authenticated under `secret`'s key.
    pub fn expect(self: &Arc<Self>, secret: &str) -> Expect {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut w = self.waiters.lock().unwrap_or_else(|p| p.into_inner());
        w.next += 1;
        let id = w.next;
        w.list.push(Waiter { id, tkey: super::transport_key(secret), peer_ips: Vec::new(), tx });
        drop(w);
        Expect { id, listener: self.clone(), rx: Some(rx) }
    }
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
    if let Some(l) = context.direct_listener() {
        return Ok(Some(l.port()));
    }
    let wanted = port::wanted(context.setting(port::SETTING, None).as_deref());
    let l = DirectListener::bind(wanted)?;
    let p = l.port();
    context.set_direct_listener(l);
    Ok(Some(p))
}

/// Which registered attempt an inbound connection is for: among the keys
/// whose dialer tag matches `tag`, the only one, else the only one whose peer
/// advertised `remote`; `None` when no key matches or the match is not
/// unique. Every key is tried, so the time taken does not say which matched.
/// Pure.
fn pick(keys: &[([u8; 32], &[IpAddr])], km: &[u8; 32], tag: &[u8; 32], remote: IpAddr) -> Option<usize> {
    let remote = remote.to_canonical();
    let mut hits = Vec::new();
    for (i, (tkey, _)) in keys.iter().enumerate() {
        if super::ct_eq(&super::auth_tag(tkey, km, "dialer"), tag) {
            hits.push(i);
        }
    }
    match hits.as_slice() {
        [one] => Some(*one),
        [] => None,
        many => {
            let from_peer: Vec<usize> = many.iter().copied().filter(|i| keys[*i].1.contains(&remote)).collect();
            (from_peer.len() == 1).then(|| from_peer[0])
        }
    }
}

async fn accept_loop(ep: Endpoint, waiters: Arc<Mutex<Waiters>>) {
    let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_ACCEPTS));
    while let Some(incoming) = ep.accept().await {
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let waiters = waiters.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let r = tokio::time::timeout(ACCEPT_AUTH_BUDGET, async {
                let conn = incoming.await.map_err(|e| super::handshake_error(e, "direct listener handshake"))?;
                hand_over(conn, &waiters).await
            })
            .await;
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => crate::hooks::trace(&format!("tunlion: direct listener: {e:#}")),
                Err(_) => crate::hooks::trace("tunlion: direct listener: an inbound connection did not authenticate in time"),
            }
        });
    }
}

/// Read the dialer's tag, find its attempt, answer, and hand the connection
/// over; close it when no attempt claims it.
async fn hand_over(conn: quinn::Connection, waiters: &Mutex<Waiters>) -> Result<()> {
    let km = super::keying_material(&conn)?;
    let (mut send, mut recv) = conn.accept_bi().await.context("accept auth stream")?;
    let mut tag = [0u8; 32];
    recv.read_exact(&mut tag).await.context("read auth tag")?;
    let remote: SocketAddr = conn.remote_address();
    let waiter = {
        let mut w = waiters.lock().unwrap_or_else(|p| p.into_inner());
        let keys: Vec<([u8; 32], &[IpAddr])> = w.list.iter().map(|x| (x.tkey, x.peer_ips.as_slice())).collect();
        pick(&keys, &km, &tag, remote.ip()).map(|i| w.list.remove(i))
    };
    let Some(waiter) = waiter else {
        conn.close(quinn::VarInt::from_u32(0x4e41), b"no attempt");
        return Err(anyhow!("DIRECT-AUTH-FAIL: no direct attempt here matches the dialer from {remote}"));
    };
    send.write_all(&super::auth_tag(&waiter.tkey, &km, "acceptor")).await.context("write auth tag")?;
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

    fn local_port(a: &super::super::AttemptEndpoint) -> u16 {
        #[cfg(not(feature = "sim"))]
        let ep = &a.endpoint;
        #[cfg(feature = "sim")]
        let ep = match &a.endpoint {
            super::super::BoundEndpoint::Real(ep) => ep,
            super::super::BoundEndpoint::Sim { .. } => panic!("no sim backend here"),
        };
        ep.local_addr().unwrap().port()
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
        for i in 0..3 {
            let a = super::super::bind_endpoint_with_context(&ctx, &format!("secret-{i}")).unwrap();
            assert_eq!(a.port, want, "attempt {i} advertises the fixed port");
            assert_eq!(local_port(&a), want, "attempt {i} dials and listens on the fixed port");
            assert!(a.inbound.is_some(), "attempt {i} is reached through the listener");
        }
    }

    /// Without a listener (a one-shot command) an attempt binds its own.
    #[tokio::test]
    async fn a_one_shot_attempt_binds_its_own_port() {
        let ctx = crate::TransportContext::default();
        let a = super::super::bind_endpoint_with_context(&ctx, "s").unwrap();
        assert!(a.inbound.is_none());
        assert_eq!(local_port(&a), a.port);
        assert_ne!(a.port, 0);
    }

    /// A port another program holds: the listener takes an ephemeral port,
    /// the daemon still starts, and the note says which.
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
        let a = super::super::bind_endpoint_with_context(&ctx, "s").unwrap();
        assert_eq!(a.port, held.port, "attempts advertise the port really held");
    }

    /// Two daemons, each on its fixed port, race each other: each end's
    /// dial arrives on the other's listener, is matched to its attempt by the
    /// pair secret, and both ends get the link.
    #[tokio::test]
    async fn two_daemons_link_through_their_listeners() {
        let run = async {
            let (pa, pb) = (free_port(), free_port());
            let (ca, cb) = (context_with_port(pa), context_with_port(pb));
            start(&ca).unwrap();
            start(&cb).unwrap();
            let secret = "pair-secret-for-the-listener-test";
            let aa = super::super::bind_endpoint_with_context(&ca, secret).unwrap();
            let ab = super::super::bind_endpoint_with_context(&cb, secret).unwrap();
            // Another attempt on A's listener under another key: not taken.
            let _other = super::super::bind_endpoint_with_context(&ca, "another-secret").unwrap();
            let (ta, _ra) = tokio::sync::mpsc::unbounded_channel();
            let (tb, _rb) = tokio::sync::mpsc::unbounded_channel();
            let race = |ctx: crate::TransportContext, a: super::super::AttemptEndpoint, peer: u16, me: &'static str, them: &'static str, tx| async move {
                super::super::race_connect_legs(
                    &ctx,
                    a.endpoint,
                    a.inbound,
                    vec![format!("127.0.0.1:{peer}")],
                    secret,
                    format!("pid-{them}"),
                    crate::net::AttemptId::next(),
                    format!("uid-{me}"),
                    format!("uid-{them}"),
                    format!("id-{me}"),
                    tx,
                    "direct-quic",
                    None,
                    Arc::new(AtomicBool::new(false)),
                    Arc::new(AtomicBool::new(false)),
                    super::super::RefusalSlot::default(),
                    Vec::new(),
                )
                .await
            };
            let (wa, wb) = tokio::join!(race(ca.clone(), aa, pb, "a", "b", ta), race(cb.clone(), ab, pa, "b", "a", tb));
            let (wa, wb) = (wa.expect("A linked"), wb.expect("B linked"));
            assert_eq!(wa.1, "direct-quic");
            assert_eq!(wb.1, "direct-quic");
            // Both ends picked the same connection: A's far end is B's port.
            let ra = wa.0.transport().remote_addr().expect("A's remote");
            let rb = wb.0.transport().remote_addr().expect("B's remote");
            assert_eq!(ra.port(), pb, "A's link is to B's fixed port");
            assert_eq!(rb.port(), pa, "B's link is to A's fixed port");
            // The listeners stay open for the next link.
            assert_eq!(ca.direct_listener().unwrap().endpoint().local_addr().unwrap().port(), pa);
        };
        tokio::time::timeout(Duration::from_secs(60), run).await.expect("two daemons linked within 60s");
    }

    /// An inbound connection that no attempt claims is closed, not parked.
    #[tokio::test]
    async fn an_unclaimed_dial_is_refused() {
        let want = free_port();
        let ctx = context_with_port(want);
        start(&ctx).unwrap();
        let _mine = super::super::bind_endpoint_with_context(&ctx, "mine").unwrap();
        let (dial, _) = super::super::bind_endpoint().unwrap();
        let conn = tokio::time::timeout(BOUND, async {
            dial.connect(format!("127.0.0.1:{want}").parse().unwrap(), "filament-direct").unwrap().await
        })
        .await
        .expect("handshake in time")
        .expect("QUIC handshake with the listener");
        let tkey = super::super::transport_key("not-mine");
        let r = tokio::time::timeout(BOUND, super::super::authenticate(&conn, &tkey, true)).await.expect("auth ends in time");
        assert!(r.is_err(), "a stranger's key is never answered");
    }

    fn km() -> [u8; 32] {
        [7; 32]
    }

    #[test]
    fn the_one_matching_key_gets_the_connection() {
        let a = super::super::transport_key("secret-a");
        let b = super::super::transport_key("secret-b");
        let tag = super::super::auth_tag(&b, &km(), "dialer");
        let none: &[IpAddr] = &[];
        let keys = [(a, none), (b, none)];
        assert_eq!(pick(&keys, &km(), &tag, "203.0.113.9".parse().unwrap()), Some(1));
        let stranger = super::super::auth_tag(&super::super::transport_key("other"), &km(), "dialer");
        assert_eq!(pick(&keys, &km(), &stranger, "203.0.113.9".parse().unwrap()), None);
        // An acceptor's tag is never taken for a dialer's.
        let reflected = super::super::auth_tag(&b, &km(), "acceptor");
        assert_eq!(pick(&keys, &km(), &reflected, "203.0.113.9".parse().unwrap()), None);
    }

    #[test]
    fn a_shared_key_goes_only_to_the_attempt_whose_peer_dialed() {
        let fleet = super::super::transport_key("fleet-rv");
        let tag = super::super::auth_tag(&fleet, &km(), "dialer");
        let a: Vec<IpAddr> = vec!["198.51.100.1".parse().unwrap()];
        let b: Vec<IpAddr> = vec!["198.51.100.2".parse().unwrap()];
        let keys = [(fleet, a.as_slice()), (fleet, b.as_slice())];
        assert_eq!(pick(&keys, &km(), &tag, "198.51.100.2".parse().unwrap()), Some(1));
        // A v4-mapped source is the same address.
        assert_eq!(pick(&keys, &km(), &tag, "::ffff:198.51.100.1".parse().unwrap()), Some(0));
        // Neither peer advertised it: refused, never a guess.
        assert_eq!(pick(&keys, &km(), &tag, "198.51.100.3".parse().unwrap()), None);
    }
}
