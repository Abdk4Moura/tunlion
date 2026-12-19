//! A TURN allocation as quinn's UDP socket (docs/design/quic-over-turn.md,
//! 4.1 and 4.2).
//!
//! quinn sees an ordinary socket whose local address is our relayed address and
//! whose peers are addressed by their own addresses (a peer's relayed address,
//! or the plain address of a peer that sends to ours). Underneath, every QUIC
//! datagram is one ChannelData message to the TURN server:
//!
//! - `try_send` frames the datagram for the channel bound to its destination.
//!   A destination with no channel yet has its packets held (at most
//!   [`HELD_MAX`]) while the control task binds one, then sent in order. Never a
//!   Send indication: its 36 bytes would break the MTU budget (4.2).
//! - A reader task is the socket's only reader. ChannelData becomes a datagram
//!   from the channel's peer; a Data indication (a peer we permitted but have no
//!   channel for, typically the first packets of a peer dialing our relayed
//!   address) becomes a datagram from its sender and starts a binding for it;
//!   a STUN response goes to the control transaction waiting for it.
//! - Datagrams go to [`RelayView`]s: one allocation serves many links, each a
//!   view that receives what its peer sends (or, for an acceptor that does not
//!   know its peer yet, what no other view claims), each under its own quinn
//!   endpoint. The daemon holds one allocation this way (design 4.1).
//! - The control task owns the [`Session`]: it binds channels, installs
//!   permissions, refreshes the allocation at half its lifetime, rebinds
//!   channels and permissions before they lapse, and releases the allocation.
//!
//! Loss of the allocation latches [`RelaySocket::lost`]: the server saying the
//! allocation is not there (437), a request it never answered, the server's
//! port refusing our packets, or the allocation's granted lifetime running out
//! with no refresh accepted. Any other refusal (expired credentials above all:
//! a request after the REST credential's expiry is refused, while the
//! allocation keeps relaying until its lifetime ends) says nothing about the
//! allocation, and latches nothing ([`refusal_says_gone`]). The link above
//! reads a latch as a dead path (4.7).
//!
//! No ECN (a TURN server does not carry it between its legs), one datagram per
//! send and receive (no GSO or GRO), and `may_fragment` is true unless the
//! server granted DONT-FRAGMENT, which also decides whether quinn runs path MTU
//! discovery at all.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use webrtc::stun::message::{
    Message, Setter, METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_REFRESH,
};
use webrtc::turn::proto::lifetime::Lifetime;

use super::turn_client::{
    channel_bind_attrs, decode_channel_data, encode_channel_data, granted_lifetime,
    parse_data_indication, parse_response, permission_attrs, Allocation, Credentials, Session,
    TurnClient, TurnError, CHANNEL_DATA_HEADER, FIRST_CHANNEL, RTO,
};

/// Packets held for one destination while its channel is being bound.
pub const HELD_MAX: usize = 64;
/// The last channel number this socket hands out (RFC 8656 allows up to 0x4FFF).
const LAST_CHANNEL: u16 = 0x4FFF;
/// A channel binding lasts 10 minutes; rebind at 5 (the turn crate's choice).
const REBIND_EVERY: Duration = Duration::from_secs(300);
/// A permission lasts 5 minutes; reinstall at 4.
const REPERMIT_EVERY: Duration = Duration::from_secs(240);

enum Cmd {
    /// Bind a channel to this peer (from `try_send` or an indication).
    Bind(SocketAddr),
    /// Bind a channel to this peer and say when it is done.
    BindNow(SocketAddr, oneshot::Sender<Result<(), TurnError>>),
    Permit(Vec<IpAddr>, oneshot::Sender<Result<(), TurnError>>),
    Release(oneshot::Sender<Result<(), TurnError>>),
    Check(oneshot::Sender<Result<(), TurnError>>),
}

#[derive(Default)]
struct Channels {
    by_peer: HashMap<SocketAddr, u16>,
    by_number: HashMap<u16, SocketAddr>,
    /// Packets waiting for a channel, by destination. A key here means a bind
    /// is in flight for it.
    held: HashMap<SocketAddr, Vec<Vec<u8>>>,
    next: u16,
}

impl Channels {
    fn number_for(&mut self, peer: SocketAddr) -> Option<u16> {
        if let Some(n) = self.by_peer.get(&peer) {
            return Some(*n);
        }
        let n = if self.next == 0 {
            FIRST_CHANNEL
        } else {
            self.next
        };
        if n > LAST_CHANNEL {
            return None;
        }
        self.next = n + 1;
        Some(n)
    }
}

/// See the module docs.
pub struct RelaySocket {
    io: Arc<UdpSocket>,
    /// Where the reader task delivers each peer's packets (see [`RelayView`]).
    views: Mutex<Views>,
    /// Ends the reader task when the socket is dropped.
    _reader_stop: oneshot::Sender<()>,
    server: SocketAddr,
    allocation: Allocation,
    channels: Mutex<Channels>,
    waiters: Mutex<HashMap<[u8; 12], oneshot::Sender<Message>>>,
    control: mpsc::UnboundedSender<Cmd>,
    lost: AtomicBool,
    why: Mutex<Option<String>>,
    /// Says `true` once, when the socket is latched lost.
    lost_tx: tokio::sync::watch::Sender<bool>,
    /// A TCP or TLS leg's stream bridge, kept alive as long as the socket.
    bridges: Mutex<Option<Arc<crate::turn_bridge::TurnBridges>>>,
}

impl fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket")
            .field("server", &self.server)
            .field("relayed", &self.allocation.relayed)
            .field("lost", &self.lost())
            .finish_non_exhaustive()
    }
}

impl RelaySocket {
    /// Allocate a UDP relay on `server` and wrap it. Asks for DONT-FRAGMENT
    /// and allocates without it when the server refuses with 420.
    pub async fn allocate(
        server: SocketAddr,
        creds: Credentials,
    ) -> Result<Arc<RelaySocket>, TurnError> {
        let mut client = TurnClient::connect(server, creds).await?;
        let allocation = match client.allocate(true, None).await {
            Err(TurnError::Refused { code: 420, .. }) => client.allocate(false, None).await?,
            other => other?,
        };
        let (io, session, _early) = client.into_parts();
        let io = Arc::new(io);
        let (tx, rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let sock = Arc::new(RelaySocket {
            io: io.clone(),
            views: Mutex::new(Views::default()),
            _reader_stop: stop_tx,
            server,
            allocation,
            channels: Mutex::new(Channels::default()),
            waiters: Mutex::new(HashMap::new()),
            control: tx,
            lost: AtomicBool::new(false),
            why: Mutex::new(None),
            lost_tx: tokio::sync::watch::channel(false).0,
            bridges: Mutex::new(None),
        });
        tokio::spawn(control(
            Arc::downgrade(&sock),
            session,
            rx,
            allocation.lifetime,
        ));
        tokio::spawn(reader(io, Arc::downgrade(&sock), stop_rx));
        Ok(sock)
    }

    /// Keep the stream bridge this allocation rides (a TCP or TLS leg) alive
    /// as long as the socket.
    pub fn hold(&self, bridges: Arc<crate::turn_bridge::TurnBridges>) {
        *self.bridges.lock().expect("bridges") = Some(bridges);
    }

    /// Our relayed address: what peers send to.
    pub fn relayed(&self) -> SocketAddr {
        self.allocation.relayed
    }

    /// The TURN server this allocation is on.
    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Whether the server granted DONT-FRAGMENT.
    pub fn dont_fragment(&self) -> bool {
        self.allocation.dont_fragment
    }

    /// The allocation is gone (see the module docs). Never unlatches.
    pub fn lost(&self) -> bool {
        self.lost.load(Ordering::Relaxed)
    }

    /// Why it was lost, once it was.
    pub fn lost_reason(&self) -> Option<String> {
        self.why.lock().expect("why").clone()
    }

    /// Install permissions for these peer IPs: a peer that will send to our
    /// relayed address from a port we do not know yet.
    pub async fn permit(&self, ips: Vec<IpAddr>) -> Result<(), TurnError> {
        self.ask(|tx| Cmd::Permit(ips, tx)).await
    }

    /// Bind a channel to `peer` now, before the first packet to it.
    pub async fn bind(&self, peer: SocketAddr) -> Result<(), TurnError> {
        if self
            .channels
            .lock()
            .expect("channels")
            .by_peer
            .contains_key(&peer)
        {
            return Ok(());
        }
        self.ask(|tx| Cmd::BindNow(peer, tx)).await
    }

    /// Ask the server whether the allocation is still there, by refreshing it
    /// now. A refusal or no answer latches [`Self::lost`]. For a path that went
    /// quiet: the server never says it dropped an allocation.
    pub async fn check(&self) -> Result<(), TurnError> {
        self.ask(Cmd::Check).await
    }

    /// Release the allocation (Refresh with lifetime 0). The socket is lost
    /// afterwards.
    pub async fn release(&self) -> Result<(), TurnError> {
        self.ask(Cmd::Release).await
    }

    /// The channel number bound to `peer`, if any.
    pub fn channel(&self, peer: SocketAddr) -> Option<u16> {
        self.channels
            .lock()
            .expect("channels")
            .by_peer
            .get(&peer)
            .copied()
    }

    async fn ask(
        &self,
        cmd: impl FnOnce(oneshot::Sender<Result<(), TurnError>>) -> Cmd,
    ) -> Result<(), TurnError> {
        let (tx, rx) = oneshot::channel();
        self.control
            .send(cmd(tx))
            .map_err(|_| TurnError::Io("relay control task ended".into()))?;
        rx.await
            .map_err(|_| TurnError::Io("relay control task ended".into()))?
    }

    fn mark_lost(&self, why: String) {
        if !self.lost.swap(true, Ordering::Relaxed) {
            *self.why.lock().expect("why") = Some(why);
            self.lost_tx.send_replace(true);
        }
    }

    /// Returns once the socket is lost (at once if it already is): the event
    /// a link riding it waits on, instead of asking [`Self::lost`] on a timer.
    pub async fn until_lost(&self) {
        let mut rx = self.lost_tx.subscribe();
        let _ = rx.wait_for(|lost| *lost).await;
    }

    /// Ask the control task for a channel to `peer` unless one is bound or in
    /// flight.
    fn want_channel(&self, peer: SocketAddr) {
        let mut ch = self.channels.lock().expect("channels");
        if ch.by_peer.contains_key(&peer) || ch.held.contains_key(&peer) {
            return;
        }
        ch.held.insert(peer, Vec::new());
        let _ = self.control.send(Cmd::Bind(peer));
    }
}

impl RelaySocket {
    /// A quinn socket over this allocation that receives only what `peer`
    /// sends (one link's view); `None` receives what no peer view claims
    /// (an acceptor that does not know its peer's address yet). One
    /// allocation serves many links this way, each with its own endpoint.
    pub fn view(self: &Arc<Self>, peer: Option<SocketAddr>) -> Arc<RelayView> {
        let (tx, rx) = mpsc::channel(VIEW_QUEUE);
        let mut v = self.views.lock().expect("views");
        match peer {
            Some(p) => {
                v.by_peer.insert(p, tx.clone());
            }
            None => v.any = Some(tx.clone()),
        }
        Arc::new(RelayView {
            sock: self.clone(),
            peer,
            tx,
            rx: Mutex::new(rx),
        })
    }

    /// A view that receives what a peer sends from any port of these IPs:
    /// the peer's plain socket dialing our relayed address (the half-relay
    /// shape), whose port the server sees only when its first packet
    /// arrives. The first address heard from is pinned to this view, so a
    /// later view for the same IP does not take its packets. Add the peer's
    /// relayed address with [`RelayView::receive_from`] once it is known.
    pub fn view_from(self: &Arc<Self>, ips: &[IpAddr]) -> Arc<RelayView> {
        let (tx, rx) = mpsc::channel(VIEW_QUEUE);
        let mut v = self.views.lock().expect("views");
        for ip in ips {
            v.by_ip.insert(*ip, tx.clone());
        }
        Arc::new(RelayView {
            sock: self.clone(),
            peer: None,
            tx,
            rx: Mutex::new(rx),
        })
    }

    /// Send one datagram to `dest` as ChannelData, holding it while the
    /// channel is being bound (see the module docs).
    fn send_datagram(&self, dest: SocketAddr, contents: &[u8]) -> io::Result<()> {
        if self.lost() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "TURN allocation lost",
            ));
        }
        let channel = {
            let mut ch = self.channels.lock().expect("channels");
            match ch.by_peer.get(&dest) {
                Some(n) => *n,
                None => {
                    let first = !ch.held.contains_key(&dest);
                    let held = ch.held.entry(dest).or_default();
                    if held.len() < HELD_MAX {
                        held.push(contents.to_vec());
                    }
                    drop(ch);
                    if first {
                        let _ = self.control.send(Cmd::Bind(dest));
                    }
                    return Ok(());
                }
            }
        };
        let mut out = Vec::with_capacity(CHANNEL_DATA_HEADER + contents.len());
        encode_channel_data(channel, contents, &mut out);
        self.io.try_send(&out).map(|_| ())
    }

    /// Hand a peer's datagram to the view that receives it; dropped when the
    /// view's queue is full or nothing receives it, as UDP would.
    fn deliver(&self, from: SocketAddr, data: Vec<u8>) {
        let mut v = self.views.lock().expect("views");
        if !v.by_peer.contains_key(&from) {
            if let Some(tx) = v.by_ip.get(&from.ip()).cloned() {
                // Pin the address to the view that took it (`view_from`).
                v.by_peer.insert(from, tx);
            }
        }
        let tx = v.by_peer.get(&from).or(v.any.as_ref());
        if let Some(tx) = tx {
            let _ = tx.try_send((from, data));
        }
    }
}

/// Packets queued for one view before it reads them.
const VIEW_QUEUE: usize = 1024;

#[derive(Default)]
struct Views {
    by_peer: HashMap<SocketAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    /// A view for a peer's plain socket, by IP (`RelaySocket::view_from`).
    by_ip: HashMap<IpAddr, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    any: Option<mpsc::Sender<(SocketAddr, Vec<u8>)>>,
}

/// The socket's only reader: ChannelData and Data indications go to the view
/// of their peer (an indication also starts a binding back), STUN answers to
/// the control transaction waiting for them. Ends when the socket is dropped.
async fn reader(io: Arc<UdpSocket>, sock: Weak<RelaySocket>, mut stop: oneshot::Receiver<()>) {
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = tokio::select! {
            _ = &mut stop => return,
            r = io.recv(&mut buf) => match r {
                Ok(n) => n,
                Err(e) => {
                    let Some(s) = sock.upgrade() else { return };
                    if e.kind() == io::ErrorKind::ConnectionRefused {
                        // The server's port refused us: nothing there any more.
                        s.mark_lost(format!("TURN server {} refused: {e}", s.server));
                    }
                    continue;
                }
            },
        };
        let Some(s) = sock.upgrade() else { return };
        if let Some((number, data)) = decode_channel_data(&buf[..n]) {
            let peer = s
                .channels
                .lock()
                .expect("channels")
                .by_number
                .get(&number)
                .copied();
            if let Some(peer) = peer {
                s.deliver(peer, data.to_vec());
            }
            continue;
        }
        if let Some((from, data)) = parse_data_indication(&buf[..n]) {
            s.want_channel(from);
            s.deliver(from, data);
            continue;
        }
        if let Some(res) = parse_response(&buf[..n]) {
            if let Some(w) = s
                .waiters
                .lock()
                .expect("waiters")
                .remove(&res.transaction_id.0)
            {
                let _ = w.send(res);
            }
        }
    }
}

/// One link's quinn socket over a shared allocation ([`RelaySocket::view`]).
pub struct RelayView {
    sock: Arc<RelaySocket>,
    peer: Option<SocketAddr>,
    /// This view's queue, to register more addresses for it.
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
}

impl fmt::Debug for RelayView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RelayView({:?} for {:?})",
            self.sock.relayed(),
            self.peer
        )
    }
}

impl RelayView {
    pub fn socket(&self) -> &Arc<RelaySocket> {
        &self.sock
    }

    /// Receive what `addr` sends too (a peer's relayed address learned
    /// after the view was made).
    pub fn receive_from(&self, addr: SocketAddr) {
        self.sock
            .views
            .lock()
            .expect("views")
            .by_peer
            .insert(addr, self.tx.clone());
    }
}

impl Drop for RelayView {
    /// Unregister every address this view receives from, and only where a
    /// later view has not taken it over.
    fn drop(&mut self) {
        let mut v = self.sock.views.lock().expect("views");
        let mine = |tx: &mpsc::Sender<(SocketAddr, Vec<u8>)>| tx.same_channel(&self.tx);
        v.by_peer.retain(|_, tx| !mine(tx));
        v.by_ip.retain(|_, tx| !mine(tx));
        if v.any.as_ref().is_some_and(mine) {
            v.any = None;
        }
    }
}

impl AsyncUdpSocket for RelayView {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self.sock.clone()))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.sock
            .send_datagram(transmit.destination, transmit.contents)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().expect("view queue");
        match ready!(rx.poll_recv(cx)) {
            Some((from, data)) => {
                let len = data.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&data[..len]);
                meta[0] = RecvMeta {
                    addr: from,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            // The socket is gone: nothing will ever arrive.
            None => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.sock.allocation.relayed)
    }

    fn may_fragment(&self) -> bool {
        !self.sock.allocation.dont_fragment
    }
}

#[derive(Debug)]
struct Poller(Arc<RelaySocket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

/// One request through the socket: the answer arrives via the reader task.
async fn transact(
    sock: &RelaySocket,
    session: &mut Session,
    method: webrtc::stun::message::Method,
    attrs: Vec<Box<dyn Setter + Send>>,
) -> Result<Message, TurnError> {
    let name = super::turn_client::method_name(method);
    let mut retries = 0;
    loop {
        let msg = session.build(method, &attrs)?;
        let id = msg.transaction_id.0;
        let (tx, mut rx) = oneshot::channel();
        sock.waiters.lock().expect("waiters").insert(id, tx);
        let mut answer = None;
        for wait in RTO {
            if let Err(e) = sock.io.send(&msg.raw).await {
                sock.waiters.lock().expect("waiters").remove(&id);
                return Err(TurnError::Io(e.to_string()));
            }
            match tokio::time::timeout(wait, &mut rx).await {
                Ok(Ok(m)) => {
                    answer = Some(m);
                    break;
                }
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
        sock.waiters.lock().expect("waiters").remove(&id);
        let res = answer.ok_or(TurnError::Timeout { method: name })?;
        if let Some(ok) = session.answer(method, res, &mut retries)? {
            return Ok(ok);
        }
    }
}

/// Bind `peer`'s channel, then send what was held for it.
async fn bind_one(
    sock: &RelaySocket,
    session: &mut Session,
    peer: SocketAddr,
) -> Result<(), TurnError> {
    let number = sock.channels.lock().expect("channels").number_for(peer);
    let Some(number) = number else {
        sock.channels.lock().expect("channels").held.remove(&peer);
        return Err(TurnError::Protocol("no channel numbers left".into()));
    };
    let r = transact(
        sock,
        session,
        METHOD_CHANNEL_BIND,
        channel_bind_attrs(number, peer),
    )
    .await;
    let held = {
        let mut ch = sock.channels.lock().expect("channels");
        if r.is_ok() {
            ch.by_peer.insert(peer, number);
            ch.by_number.insert(number, peer);
        }
        ch.held.remove(&peer).unwrap_or_default()
    };
    r?;
    let mut out = Vec::new();
    for p in held {
        encode_channel_data(number, &p, &mut out);
        let _ = sock.io.send(&out).await;
    }
    Ok(())
}

/// Does this failed request say the allocation is gone? The one place that
/// decides it. Gone: the server says there is no such allocation (437
/// Allocation Mismatch), it never answered, or our socket to it failed. Any
/// other refusal was a refusal of the REQUEST: above all the 400 or 401 a
/// request gets once the REST credential it is signed with has expired,
/// while the allocation it names keeps relaying until its granted lifetime
/// ends. Rotation moves links off such an allocation before then; read as
/// lost, a check made during the move killed the link it was moving (R4).
pub(crate) fn refusal_says_gone(e: &TurnError) -> bool {
    match e {
        TurnError::Refused { code, .. } => *code == 437,
        TurnError::Timeout { .. } | TurnError::Io(_) => true,
        TurnError::Protocol(_) => false,
    }
}

/// Latch the socket lost when `e` says the allocation is gone.
fn latch_if_gone(sock: &RelaySocket, what: &str, e: &TurnError) {
    if refusal_says_gone(e) {
        sock.mark_lost(format!("{what}: {e}"));
    }
}

/// Refresh the allocation. A refusal latches it lost only when it says the
/// allocation is gone ([`refusal_says_gone`]); an accepted refresh moves its
/// expiry (`expires`) to the lifetime granted.
async fn refresh_once(
    sock: &RelaySocket,
    session: &mut Session,
    lifetime: Duration,
    expires: &mut tokio::time::Instant,
) -> Result<(), TurnError> {
    let attrs: Vec<Box<dyn Setter + Send>> = vec![Box::new(Lifetime(lifetime))];
    match transact(sock, session, METHOD_REFRESH, attrs).await {
        Ok(res) if granted_lifetime(&res).is_some_and(|l| l.is_zero()) => {
            sock.mark_lost("refresh granted no lifetime".into());
            Err(TurnError::Protocol("refresh granted no lifetime".into()))
        }
        Ok(res) => {
            *expires = tokio::time::Instant::now() + granted_lifetime(&res).unwrap_or(lifetime);
            Ok(())
        }
        Err(e) => {
            latch_if_gone(sock, "refresh", &e);
            Err(e)
        }
    }
}

/// The control task. Holds the socket weakly: it ends when the socket is
/// dropped (its command sender goes with it).
async fn control(
    sock: Weak<RelaySocket>,
    mut session: Session,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    lifetime: Duration,
) {
    let refresh_every = (lifetime / 2).max(Duration::from_secs(30));
    let mut refresh =
        tokio::time::interval_at(tokio::time::Instant::now() + refresh_every, refresh_every);
    let mut rebind =
        tokio::time::interval_at(tokio::time::Instant::now() + REBIND_EVERY, REBIND_EVERY);
    let mut repermit =
        tokio::time::interval_at(tokio::time::Instant::now() + REPERMIT_EVERY, REPERMIT_EVERY);
    let mut permitted: HashSet<IpAddr> = HashSet::new();
    // When the server lets the allocation go unless a refresh is accepted
    // first: a refusal that is not a loss leaves it relaying until then.
    let mut expires = tokio::time::Instant::now() + lifetime;
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { return };
                let Some(s) = sock.upgrade() else { return };
                match cmd {
                    Cmd::Bind(peer) => {
                        let _ = bind_one(&s, &mut session, peer).await;
                    }
                    Cmd::BindNow(peer, done) => {
                        let r = if s.channel(peer).is_some() { Ok(()) } else {
                            s.channels.lock().expect("channels").held.entry(peer).or_default();
                            bind_one(&s, &mut session, peer).await
                        };
                        let _ = done.send(r);
                    }
                    Cmd::Permit(ips, done) => {
                        let r = transact(&s, &mut session, METHOD_CREATE_PERMISSION, permission_attrs(&ips)).await;
                        if r.is_ok() {
                            permitted.extend(ips);
                        }
                        let _ = done.send(r.map(|_| ()));
                    }
                    Cmd::Check(done) => {
                        let _ = done.send(refresh_once(&s, &mut session, lifetime, &mut expires).await);
                    }
                    Cmd::Release(done) => {
                        // Lost from the moment it is given up, answered or not.
                        s.mark_lost("released".into());
                        let attrs: Vec<Box<dyn Setter + Send>> = vec![Box::new(Lifetime(Duration::ZERO))];
                        let r = transact(&s, &mut session, METHOD_REFRESH, attrs).await;
                        let _ = done.send(r.map(|_| ()));
                        return;
                    }
                }
            }
            _ = refresh.tick() => {
                let Some(s) = sock.upgrade() else { return };
                let _ = refresh_once(&s, &mut session, lifetime, &mut expires).await;
            }
            _ = tokio::time::sleep_until(expires) => {
                let Some(s) = sock.upgrade() else { return };
                s.mark_lost("the allocation's lifetime ran out with no refresh accepted".into());
                return;
            }
            _ = rebind.tick() => {
                let Some(s) = sock.upgrade() else { return };
                let bound: Vec<(SocketAddr, u16)> =
                    s.channels.lock().expect("channels").by_peer.iter().map(|(p, n)| (*p, *n)).collect();
                for (peer, number) in bound {
                    if let Err(e) = transact(&s, &mut session, METHOD_CHANNEL_BIND, channel_bind_attrs(number, peer)).await {
                        latch_if_gone(&s, &format!("channel rebind for {peer}"), &e);
                    }
                }
            }
            _ = repermit.tick() => {
                let Some(s) = sock.upgrade() else { return };
                if !permitted.is_empty() {
                    let ips: Vec<IpAddr> = permitted.iter().copied().collect();
                    if let Err(e) = transact(&s, &mut session, METHOD_CREATE_PERMISSION, permission_attrs(&ips)).await {
                        latch_if_gone(&s, "permission refresh", &e);
                    }
                }
            }
        }
    }
}
