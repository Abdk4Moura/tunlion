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
//! Loss of the allocation latches [`RelaySocket::lost`]: a refresh or rebind the
//! server refused, one it never answered once the leg had drained
//! ([`unanswered_is_gone`]), or the server's port refusing our packets. A
//! request late behind a congested leg is not a loss: it is sent again, in
//! order. The link above reads a loss as a dead path (4.7).
//!
//! A move of our own is not a loss: when the host no longer has the local
//! address the socket sends from (a new address, a network change), the
//! allocation belongs to a 5-tuple that is gone, so the socket allocates anew
//! from the address the host has now and carries on under the same views
//! ([`RelaySocket::moved`]). Each link's path socket above sees its peer's
//! datagrams unchanged and the peer sees ours from the new relayed address,
//! which its own path socket validates (`direct::path_socket`).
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// The whole resend schedule: how long a request goes unanswered before its
/// silence is weighed at all.
const RTO_SUM: Duration = rto_sum();

const fn rto_sum() -> Duration {
    let mut ms = 0;
    let mut i = 0;
    while i < RTO.len() {
        ms += RTO[i].as_millis() as u64;
        i += 1;
    }
    Duration::from_millis(ms)
}

/// THE decision that a request the server has not answered means the
/// allocation is gone. An error answer (a 437, a refusal) says so on its own,
/// and never comes here. Silence says so only once the leg has drained:
/// `silent` is how long nothing at all came from the server (no answer, no
/// relayed data) since the request was first sent or since the last packet
/// that did, and the window is what the leg's own answers measured, the
/// resend schedule plus the slowest answer it has given. Until then the
/// request is late, not lost: a refresh queued behind a bufferbloated leg,
/// while the server's packets still arrive, is sent again, in order (the
/// relayed slow-link gate at 64 kbit/s, run 20, declared a live allocation
/// gone after the 5.75 s schedule and allocated anew under the session).
fn unanswered_is_gone(silent: Duration, slowest_answer: Duration) -> bool {
    silent >= RTO_SUM + slowest_answer
}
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
    /// Allocate anew: the local address this socket sent from is gone. Says
    /// when it is done, to a caller that waits ([`RelaySocket::move_now`]).
    Move(Option<oneshot::Sender<Result<(), TurnError>>>),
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
    /// `peer`'s channel is bound to `number`: the one place the channel
    /// table learns a binding.
    fn bound(&mut self, peer: SocketAddr, number: u16) {
        self.by_peer.insert(peer, number);
        self.by_number.insert(number, peer);
        self.next = self.next.max(number + 1);
    }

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
    /// The socket to the server; replaced when the allocation moves.
    io: Mutex<Arc<UdpSocket>>,
    /// Where the reader task delivers each peer's packets (see [`RelayView`]).
    views: Mutex<Views>,
    /// Ends the reader task when the socket is dropped (or the reader of a
    /// socket the allocation moved away from).
    reader_stop: Mutex<oneshot::Sender<()>>,
    server: SocketAddr,
    creds: Credentials,
    allocation: Mutex<Allocation>,
    /// A move is asked for and not done yet ([`RelaySocket::moved`]).
    moving: AtomicBool,
    channels: Mutex<Channels>,
    waiters: Mutex<HashMap<[u8; 12], oneshot::Sender<Message>>>,
    control: mpsc::UnboundedSender<Cmd>,
    lost: AtomicBool,
    why: Mutex<Option<String>>,
    /// Says `true` once, when the socket is latched lost.
    lost_tx: tokio::sync::watch::Sender<bool>,
    /// What the leg showed, for [`unanswered_is_gone`]: when the socket was
    /// made, when anything last came from the server (ms since `born`), and
    /// the slowest answer to a request (ms from its first copy).
    born: std::time::Instant,
    heard_ms: AtomicU64,
    slowest_answer_ms: AtomicU64,
    /// A TCP or TLS leg's stream bridge, kept alive as long as the socket.
    bridges: Mutex<Option<Arc<crate::turn_bridge::TurnBridges>>>,
}

impl fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket")
            .field("server", &self.server)
            .field("relayed", &self.relayed())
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
        let (io, session, allocation) = allocate_on(server, creds.clone()).await?;
        let io = Arc::new(io);
        let (tx, rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let sock = Arc::new(RelaySocket {
            io: Mutex::new(io.clone()),
            views: Mutex::new(Views::default()),
            reader_stop: Mutex::new(stop_tx),
            server,
            creds,
            allocation: Mutex::new(allocation),
            moving: AtomicBool::new(false),
            channels: Mutex::new(Channels::default()),
            waiters: Mutex::new(HashMap::new()),
            control: tx,
            lost: AtomicBool::new(false),
            why: Mutex::new(None),
            lost_tx: tokio::sync::watch::channel(false).0,
            born: std::time::Instant::now(),
            heard_ms: AtomicU64::new(0),
            slowest_answer_ms: AtomicU64::new(0),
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
        self.allocation.lock().expect("allocation").relayed
    }

    fn io(&self) -> Arc<UdpSocket> {
        self.io.lock().expect("relay io").clone()
    }

    /// The TURN server this allocation is on.
    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Whether the server granted DONT-FRAGMENT.
    pub fn dont_fragment(&self) -> bool {
        self.allocation.lock().expect("allocation").dont_fragment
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

    /// The host lost the local address this socket sends from: ask the
    /// control task to allocate anew (once, until it has).
    pub(crate) fn moved(&self) {
        if !self.moving.swap(true, Ordering::Relaxed) {
            let _ = self.control.send(Cmd::Move(None));
        }
    }

    /// [`Self::moved`], returning once the new allocation is in place.
    #[cfg(test)]
    pub(crate) async fn move_now(&self) -> Result<(), TurnError> {
        self.moving.store(true, Ordering::Relaxed);
        self.ask(|tx| Cmd::Move(Some(tx))).await
    }

    fn now_ms(&self) -> u64 {
        self.born.elapsed().as_millis() as u64
    }

    /// The wait before copy `copy` of a request first sent at `first_ms`, or
    /// `None` once its silence says the allocation is gone: the [`RTO`]
    /// schedule, then its last step for as long as [`unanswered_is_gone`]
    /// says no.
    fn resend_wait(&self, first_ms: u64, copy: usize) -> Option<Duration> {
        if let Some(wait) = RTO.get(copy) {
            return Some(*wait);
        }
        let since = first_ms.max(self.heard_ms.load(Ordering::Relaxed));
        let silent = Duration::from_millis(self.now_ms().saturating_sub(since));
        let slowest = Duration::from_millis(self.slowest_answer_ms.load(Ordering::Relaxed));
        (!unanswered_is_gone(silent, slowest)).then_some(RTO[RTO.len() - 1])
    }

    /// A request first sent at `first_ms` was answered now.
    fn answered(&self, first_ms: u64) {
        self.slowest_answer_ms
            .fetch_max(self.now_ms().saturating_sub(first_ms), Ordering::Relaxed);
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
            Some(p) => v.claim(p, tx.clone()),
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
        match self.io().try_send(&out) {
            Err(e) if crate::direct::path_socket::source_refused(&e) => {
                // Lost as UDP loses it; the allocation moves under it.
                self.moved();
                Ok(())
            }
            r => r.map(|_| ()),
        }
    }

    /// Hand a peer's datagram to the view that receives it; dropped when the
    /// view's queue is full or nothing receives it, as UDP would.
    ///
    /// Which view: [`Views::view_for`]. An address no view owned is claimed
    /// for the view that took its datagram (a peer whose own allocation
    /// moved: its datagrams now come from a new relayed address); the view's
    /// path socket accepts it and validates the address.
    fn deliver(&self, from: SocketAddr, data: Vec<u8>) {
        let mut v = self.views.lock().expect("views");
        let Some((tx, claim)) = v.view_for(from, &data) else { return };
        if claim {
            v.claim(from, tx.clone());
        }
        let _ = tx.try_send((from, data));
    }
}

/// Packets queued for one view before it reads them.
const VIEW_QUEUE: usize = 1024;


type ViewTx = mpsc::Sender<(SocketAddr, Vec<u8>)>;

#[derive(Default)]
struct Views {
    /// Each peer address's one owner: the oldest view that claims it.
    by_peer: HashMap<SocketAddr, ViewTx>,
    /// Every claim of a peer address, oldest first. A second view for one
    /// address (two links between the same pair of allocations) is reached
    /// by its connection IDs, never by the address.
    claims: Vec<(SocketAddr, ViewTx)>,
    /// A view for a peer's plain socket, by IP (`RelaySocket::view_from`).
    by_ip: HashMap<IpAddr, ViewTx>,
    any: Option<ViewTx>,
    /// Each view's endpoint tag, which every connection ID its endpoint
    /// issues carries (`path_socket::TaggedCids`).
    by_tag: HashMap<u32, ViewTx>,
}

impl Views {
    /// `tx` claims the peer address `addr`; it owns it when no view does.
    fn claim(&mut self, addr: SocketAddr, tx: ViewTx) {
        if !self.claims.iter().any(|(a, c)| *a == addr && c.same_channel(&tx)) {
            self.claims.push((addr, tx.clone()));
        }
        self.by_peer.entry(addr).or_insert(tx);
    }

    /// THE decision of which view a datagram from `from` goes to, and
    /// whether `from` is to be claimed for it:
    ///
    /// 1. A QUIC packet whose destination connection ID carries a view's
    ///    endpoint tag goes to that view, whoever owns the address.
    /// 2. A packet that opens a connection (an Initial to an ID our endpoints
    ///    did not issue) goes to the newest view claiming the address: the
    ///    one that came to build a connection.
    /// 3. Anything else (path probes, an untagged endpoint) goes to the
    ///    address's owner, then to a view for the sender's IP (the address
    ///    claimed for it), then to the view for any peer.
    fn view_for(&self, from: SocketAddr, data: &[u8]) -> Option<(ViewTx, bool)> {
        if let Some(tx) = crate::direct::path_socket::cid_tag(data).and_then(|t| self.by_tag.get(&t)) {
            return Some((tx.clone(), !self.by_peer.contains_key(&from)));
        }
        if crate::direct::path_socket::opens_connection(data) {
            if let Some((_, tx)) = self.claims.iter().rev().find(|(a, _)| *a == from) {
                return Some((tx.clone(), false));
            }
        }
        if let Some(tx) = self.by_peer.get(&from) {
            return Some((tx.clone(), false));
        }
        if let Some(tx) = self.by_ip.get(&from.ip()) {
            return Some((tx.clone(), true));
        }
        self.any.clone().map(|tx| (tx, false))
    }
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
        s.heard_ms.store(s.now_ms(), Ordering::Relaxed);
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
        self.sock.views.lock().expect("views").claim(addr, self.tx.clone());
    }

    /// The allocation this is a view of.
    pub(crate) fn allocation(&self) -> &Arc<RelaySocket> {
        &self.sock
    }

    /// The endpoint over this view issues connection IDs tagged `tag`
    /// (`path_socket::TaggedCids`): packets to them come here.
    pub(crate) fn serve(&self, tag: u32) {
        self.sock.views.lock().expect("views").by_tag.insert(tag, self.tx.clone());
    }
}

impl Drop for RelayView {
    /// Unregister every address this view receives from, and only where a
    /// later view has not taken it over.
    fn drop(&mut self) {
        let mut v = self.sock.views.lock().expect("views");
        let mine = |tx: &mpsc::Sender<(SocketAddr, Vec<u8>)>| tx.same_channel(&self.tx);
        v.claims.retain(|(_, tx)| !mine(tx));
        // An address this view owned passes to its oldest other claimant.
        let owned: Vec<SocketAddr> = v.by_peer.iter().filter(|(_, tx)| mine(tx)).map(|(a, _)| *a).collect();
        for addr in owned {
            match v.claims.iter().find(|(a, _)| *a == addr).map(|(_, tx)| tx.clone()) {
                Some(next) => {
                    v.by_peer.insert(addr, next);
                }
                None => {
                    v.by_peer.remove(&addr);
                }
            }
        }
        v.by_ip.retain(|_, tx| !mine(tx));
        v.by_tag.retain(|_, tx| !mine(tx));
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
        Ok(self.sock.relayed())
    }

    fn may_fragment(&self) -> bool {
        !self.sock.dont_fragment()
    }
}

#[derive(Debug)]
struct Poller(Arc<RelaySocket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io().poll_send_ready(cx)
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
        let first = sock.now_ms();
        let mut copy = 0;
        while let Some(wait) = sock.resend_wait(first, copy) {
            copy += 1;
            if let Err(e) = sock.io().send(&msg.raw).await {
                sock.waiters.lock().expect("waiters").remove(&id);
                if crate::direct::path_socket::source_refused(&e) {
                    return Err(TurnError::Moved(e.to_string()));
                }
                return Err(TurnError::Io(e.to_string()));
            }
            match tokio::time::timeout(wait, &mut rx).await {
                Ok(Ok(m)) => {
                    sock.answered(first);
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
            ch.bound(peer, number);
        }
        ch.held.remove(&peer).unwrap_or_default()
    };
    r?;
    let mut out = Vec::new();
    for p in held {
        encode_channel_data(number, &p, &mut out);
        let _ = sock.io().send(&out).await;
    }
    Ok(())
}

/// A failed transaction of the control task: our own move asks for a new
/// allocation ([`RelaySocket::moved`]); anything else latches the socket lost.
fn failed(sock: &RelaySocket, e: &TurnError, what: impl FnOnce() -> String) {
    match e {
        TurnError::Moved(_) => sock.moved(),
        _ => sock.mark_lost(what()),
    }
}

/// Allocate on `server`, asking for DONT-FRAGMENT and allocating without it
/// when the server refuses with 420. `carried`: the realm and nonce a
/// previous session learned (`Session::carried`), so the Allocate is
/// authenticated in its first round.
async fn allocate_on(
    server: SocketAddr,
    creds: Credentials,
) -> Result<(UdpSocket, Session, Allocation), TurnError> {
    allocate_with(server, creds, None, true).await
}

async fn allocate_with(
    server: SocketAddr,
    creds: Credentials,
    carried: Option<Session>,
    dont_fragment: bool,
) -> Result<(UdpSocket, Session, Allocation), TurnError> {
    let mut client = TurnClient::connect(server, creds).await?;
    if let Some(session) = carried {
        client.set_session(session);
    }
    // A server that refused DONT-FRAGMENT before (`dont_fragment` false: what
    // the allocation being replaced got) is not asked again, saving a round.
    let allocation = match client.allocate(dont_fragment, None).await {
        Err(TurnError::Refused { code: 420, .. }) => client.allocate(false, None).await?,
        other => other?,
    };
    let (io, session, _early) = client.into_parts();
    Ok((io, session, allocation))
}

/// The socket moved (see the module docs): a new allocation from the address
/// the host has now replaces the old one under the same views, make before
/// break. The Allocate carries the old session's realm and nonce (one round,
/// not a 401 first), and as soon as it answers every peer's channel (which
/// also installs its permission) and the remaining permissions are asked
/// for together, in one round: the data path is dark for the allocation and
/// one round, not four (slow-link run 19, relayed S2: the shell echoed after
/// 3.1-4.4 s on a 400 ms round trip). What was sent meanwhile was held per
/// peer and goes out once its channel is bound.
async fn move_allocation(
    sock: &Arc<RelaySocket>,
    session: &Session,
    permitted: &HashSet<IpAddr>,
) -> Result<Session, TurnError> {
    if sock.bridges.lock().expect("bridges").is_some() {
        return Err(TurnError::Io("a stream leg's allocation is not moved".into()));
    }
    let dont_fragment = sock.allocation.lock().expect("allocation").dont_fragment;
    let (io, mut session, allocation) =
        allocate_with(sock.server, sock.creds.clone(), Some(session.carried()), dont_fragment).await?;
    let io = Arc::new(io);
    let (stop_tx, stop_rx) = oneshot::channel();
    let was = {
        let mut a = sock.allocation.lock().expect("allocation");
        std::mem::replace(&mut *a, allocation).relayed
    };
    *sock.io.lock().expect("relay io") = io.clone();
    // The peers' channels keep their numbers, bound anew below; what is sent
    // meanwhile is held for them.
    let bound: Vec<(SocketAddr, u16)> = {
        let mut ch = sock.channels.lock().expect("channels");
        let bound: Vec<(SocketAddr, u16)> = ch.by_peer.drain().collect();
        ch.by_number.clear();
        for (peer, _) in &bound {
            ch.held.entry(*peer).or_default();
        }
        bound
    };
    // Replacing the sender ends the old socket's reader.
    *sock.reader_stop.lock().expect("reader stop") = stop_tx;
    tokio::spawn(reader(io, Arc::downgrade(sock), stop_rx));
    crate::hooks::debug(&format!(
        "tunlion: relay allocation moved: {was} -> {} (the local address it was sent from is gone)",
        allocation.relayed
    ));
    let channel_ips: HashSet<IpAddr> = bound.iter().map(|(p, _)| p.ip()).collect();
    let mut reqs: Vec<(webrtc::stun::message::Method, Vec<Box<dyn Setter + Send>>)> = bound
        .iter()
        .map(|(peer, number)| (METHOD_CHANNEL_BIND, channel_bind_attrs(*number, *peer)))
        .collect();
    let others: Vec<IpAddr> = permitted.iter().copied().filter(|ip| !channel_ips.contains(ip)).collect();
    if !others.is_empty() {
        reqs.push((METHOD_CREATE_PERMISSION, permission_attrs(&others)));
    }
    let results = transact_all(sock, &mut session, reqs).await;
    for (i, (peer, number)) in bound.iter().enumerate() {
        let held = {
            let mut ch = sock.channels.lock().expect("channels");
            if results[i].is_ok() {
                ch.bound(*peer, *number);
            }
            ch.held.remove(peer).unwrap_or_default()
        };
        if results[i].is_ok() {
            let mut out = Vec::new();
            for p in held {
                out.clear();
                encode_channel_data(*number, &p, &mut out);
                let _ = sock.io().send(&out).await;
            }
        }
    }
    if let Some(Err(e)) = results.into_iter().find(|r| r.is_err()) {
        return Err(e);
    }
    Ok(session)
}

/// Requests sent together and answered in one round (several transactions
/// in flight at once, RFC 8656), each resent on [`RelaySocket::resend_wait`]
/// until answered or the allocation is gone; one
/// the server asks to send again (a 401 or 438 with a fresh nonce) goes in
/// the next round. Results in the requests' order.
async fn transact_all(
    sock: &RelaySocket,
    session: &mut Session,
    reqs: Vec<(webrtc::stun::message::Method, Vec<Box<dyn Setter + Send>>)>,
) -> Vec<Result<Message, TurnError>> {
    let n = reqs.len();
    let mut results: Vec<Option<Result<Message, TurnError>>> = (0..n).map(|_| None).collect();
    let mut retries = vec![0u8; n];
    loop {
        let mut inflight = Vec::new();
        let open: Vec<usize> = (0..n).filter(|i| results[*i].is_none()).collect();
        for i in open {
            match session.build(reqs[i].0, &reqs[i].1) {
                Ok(msg) => {
                    let (tx, rx) = oneshot::channel();
                    sock.waiters.lock().expect("waiters").insert(msg.transaction_id.0, tx);
                    inflight.push((i, msg.transaction_id.0, msg.raw, rx, None::<Message>));
                }
                Err(e) => results[i] = Some(Err(e)),
            }
        }
        if inflight.is_empty() {
            break;
        }
        let first = sock.now_ms();
        let mut copy = 0;
        while let Some(wait) = sock.resend_wait(first, copy) {
            copy += 1;
            for (_, _, raw, _, answer) in inflight.iter() {
                if answer.is_some() {
                    continue;
                }
                if let Err(e) = sock.io().send(raw).await {
                    let err = if crate::direct::path_socket::source_refused(&e) {
                        TurnError::Moved(e.to_string())
                    } else {
                        TurnError::Io(e.to_string())
                    };
                    for (i, id, _, _, _) in &inflight {
                        sock.waiters.lock().expect("waiters").remove(id);
                        results[*i] = Some(Err(err.clone()));
                    }
                    return results.into_iter().map(|r| r.expect("set")).collect();
                }
            }
            let deadline = tokio::time::Instant::now() + wait;
            for (_, _, _, rx, answer) in inflight.iter_mut() {
                if answer.is_none() {
                    if let Ok(Ok(m)) = tokio::time::timeout_at(deadline, &mut *rx).await {
                        sock.answered(first);
                        *answer = Some(m);
                    }
                }
            }
            if inflight.iter().all(|(_, _, _, _, a)| a.is_some()) {
                break;
            }
        }
        for (i, id, _, _, answer) in inflight {
            sock.waiters.lock().expect("waiters").remove(&id);
            let method = reqs[i].0;
            results[i] = match answer {
                None => Some(Err(TurnError::Timeout { method: super::turn_client::method_name(method) })),
                Some(res) => match session.answer(method, res, &mut retries[i]) {
                    Ok(Some(ok)) => Some(Ok(ok)),
                    Ok(None) => None,
                    Err(e) => Some(Err(e)),
                },
            };
        }
    }
    results.into_iter().map(|r| r.expect("every request answered or failed")).collect()
}

/// Refresh the allocation; any failure but our own move latches it lost.
async fn refresh_once(
    sock: &RelaySocket,
    session: &mut Session,
    lifetime: Duration,
) -> Result<(), TurnError> {
    let attrs: Vec<Box<dyn Setter + Send>> = vec![Box::new(Lifetime(lifetime))];
    match transact(sock, session, METHOD_REFRESH, attrs).await {
        Ok(res) if granted_lifetime(&res).is_some_and(|l| l.is_zero()) => {
            sock.mark_lost("refresh granted no lifetime".into());
            Err(TurnError::Protocol("refresh granted no lifetime".into()))
        }
        Ok(_) => Ok(()),
        Err(e) => {
            failed(sock, &e, || format!("refresh: {e}"));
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
                        let _ = done.send(refresh_once(&s, &mut session, lifetime).await);
                    }
                    Cmd::Move(done) => {
                        let r = match move_allocation(&s, &session, &permitted).await {
                            Ok(moved) => {
                                session = moved;
                                Ok(())
                            }
                            Err(e) => {
                                s.mark_lost(format!("allocating anew after the local address went: {e}"));
                                Err(e)
                            }
                        };
                        s.moving.store(false, Ordering::Relaxed);
                        if let Some(done) = done {
                            let _ = done.send(r);
                        }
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
                let _ = refresh_once(&s, &mut session, lifetime).await;
            }
            _ = rebind.tick() => {
                let Some(s) = sock.upgrade() else { return };
                let bound: Vec<(SocketAddr, u16)> =
                    s.channels.lock().expect("channels").by_peer.iter().map(|(p, n)| (*p, *n)).collect();
                for (peer, number) in bound {
                    if let Err(e) = transact(&s, &mut session, METHOD_CHANNEL_BIND, channel_bind_attrs(number, peer)).await {
                        failed(&s, &e, || format!("channel rebind for {peer}: {e}"));
                    }
                }
            }
            _ = repermit.tick() => {
                let Some(s) = sock.upgrade() else { return };
                if !permitted.is_empty() {
                    let ips: Vec<IpAddr> = permitted.iter().copied().collect();
                    if let Err(e) = transact(&s, &mut session, METHOD_CREATE_PERMISSION, permission_attrs(&ips)).await {
                        failed(&s, &e, || format!("permission refresh: {e}"));
                    }
                }
            }
        }
    }
}
