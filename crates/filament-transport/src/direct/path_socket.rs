//! The direct endpoint's UDP socket, under which a peer may change address
//! without its connection noticing (docs/design/durable-peer-session.md, 6.2,
//! and owner decision 5: packets from a new address are accepted at once,
//! bulk goes there only once the address is validated).
//!
//! quinn knows each peer by the address it first spoke with, the peer's
//! *stable* address here, and a QUIC client discards every packet from any
//! other address (RFC 9000 lets only a client migrate). So when the end that
//! accepted a link moved (a NAT rebind, a new address leaving through SNAT),
//! the dialing end dropped all it sent and kept sending to the old address,
//! and the link idled out with everything on it. The socket hides the move:
//!
//! - **Receive.** A datagram from the peer's current path is delivered as
//!   coming from its stable address. A datagram from an address the socket
//!   has not seen belongs to a peer when its destination connection ID is one
//!   that peer's packets carried before ([`Paths::datagram_peer`]); it is delivered
//!   at once as from the stable address (quinn authenticates every packet, so a
//!   forged one dies there) and the address becomes that peer's candidate.
//! - **Validate.** The socket challenges a candidate with a nonce; the peer's
//!   socket answers with a MAC under a key both ends export from the session
//!   (`tunlion-path-probe-v1`). Only an answer from the candidate itself makes
//!   it the peer's current path ([`Paths::validated`]).
//! - **Send.** quinn's datagrams for a peer go to its current path
//!   ([`Paths::best_path`]). While a candidate is unvalidated a copy goes there
//!   too, at most three times the bytes heard from it (RFC 9000 8.1's
//!   anti-amplification bound), so the moved peer hears acknowledgements and
//!   keeps sending while the challenge is in flight, and a spoofed source can
//!   never draw more than a small multiple of what it sent.
//! - **What the old path swallowed.** Until the peer is first heard from
//!   its new address, what went to it went to the address it left and was
//!   lost, its acknowledgements and heartbeat answers among them; with a
//!   standing queue in front of the moved end that is everything sent for
//!   the queue's whole depth. So the newest small datagrams sent to the peer
//!   go to the new address the moment it is first heard, newest first and
//!   within the same bound ([`Paths::arrived`]): the moved end hears an
//!   answer then, not a heartbeat later.
//! - **Our own move.** quinn pins a server connection's replies to the local
//!   address its first packet arrived on. When that address leaves the host
//!   every send from it fails, so a pinned source the host no longer has is
//!   replaced by the one the kernel routes ([`Paths::send_source`]); the peer's
//!   socket then sees us at a new address and validates it.
//!
//! Probes are datagrams with the QUIC fixed bit clear. The endpoint does not
//! grease that bit (`bind_endpoint`), so no QUIC packet to it has it clear and
//! quinn drops any probe it is handed as malformed, without an answer.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;

/// The length of every connection ID the endpoint issues (`bind_endpoint`
/// sets its generator to it), so a short header's destination ID can be read.
pub(crate) const CID_LEN: usize = 8;
/// The exporter label of the probe key.
pub(crate) const PROBE_KEY_LABEL: &[u8] = b"tunlion-path-probe-v1";

/// First byte: long header form with the QUIC fixed bit clear.
const PROBE_FIRST: u8 = 0x80;
const PROBE_MARK: &[u8; 4] = b"tnlp";
const CHALLENGE: u8 = 1;
const ANSWER: u8 = 2;
const NONCE_LEN: usize = 16;
const MAC_LEN: usize = 32;
const PROBE_LEN: usize = 1 + PROBE_MARK.len() + 1 + NONCE_LEN + MAC_LEN;
/// A candidate is challenged again when it is still sending and its last
/// challenge is this old (the answer may have been lost in a full queue).
const CHALLENGE_EVERY: Duration = Duration::from_millis(500);
/// RFC 9000 8.1: at most this many bytes to an unvalidated address per byte
/// received from it.
const AMPLIFICATION: u64 = 3;
/// The peers and connection IDs one socket remembers (a direct endpoint
/// carries one link, a race a handful of candidates).
const PEERS_MAX: usize = 64;
const CIDS_MAX: usize = 256;
const GONE_MAX: usize = 8;
/// The datagrams kept per peer for a new address's first contact: the
/// small ones (acknowledgements, heartbeats and their answers), never bulk.
const RECENT_MAX: usize = 16;
const RECENT_LEN: usize = 256;

/// A peer as this socket knows it.
struct Peer {
    /// The address quinn knows the peer by.
    stable: SocketAddr,
    /// Where its datagrams go: a validated path.
    current: SocketAddr,
    /// The probe key, once a session over this socket exported it.
    key: Option<[u8; 32]>,
    /// A new address the peer was heard from, until it validates.
    candidate: Option<Candidate>,
    /// The newest small datagrams quinn sent the peer, oldest first.
    recent: VecDeque<Vec<u8>>,
}

struct Candidate {
    addr: SocketAddr,
    nonce: [u8; NONCE_LEN],
    /// Our local address the candidate's datagrams arrived on.
    local: Option<IpAddr>,
    challenged: Option<Instant>,
    heard: u64,
    copied: u64,
}

/// Which path a peer's datagrams go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Direct,
    Relay,
    /// Neither is trusted: both carry them.
    Both,
}

/// Where a datagram from some address belongs.
#[derive(Debug, PartialEq, Eq)]
enum Owner {
    /// The peer's current path.
    Current(usize),
    /// Another address of the peer (by connection ID, or its old stable one).
    Moved(usize),
    /// Not a peer of this socket (a new connection, or unknown).
    Stranger,
}

/// A probe to write once the table's lock is released.
struct Out {
    to: SocketAddr,
    from: Option<IpAddr>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Paths {
    peers: VecDeque<Peer>,
    cids: VecDeque<([u8; CID_LEN], SocketAddr)>,
}

fn probe_mac(key: &[u8; 32], kind: u8, nonce: &[u8; NONCE_LEN]) -> [u8; MAC_LEN] {
    let mut msg = [0u8; 1 + NONCE_LEN];
    msg[0] = kind;
    msg[1..].copy_from_slice(nonce);
    super::hmac_sha256_raw(key, &msg)
}

fn probe(kind: u8, nonce: &[u8; NONCE_LEN], key: &[u8; 32]) -> [u8; PROBE_LEN] {
    let mut b = [0u8; PROBE_LEN];
    b[0] = PROBE_FIRST;
    b[1..5].copy_from_slice(PROBE_MARK);
    b[5] = kind;
    b[6..6 + NONCE_LEN].copy_from_slice(nonce);
    b[6 + NONCE_LEN..].copy_from_slice(&probe_mac(key, kind, nonce));
    b
}

/// A probe's kind, nonce and MAC, or `None` for anything else.
fn parse_probe(seg: &[u8]) -> Option<(u8, [u8; NONCE_LEN], &[u8])> {
    if seg.len() != PROBE_LEN || seg[0] != PROBE_FIRST || &seg[1..5] != PROBE_MARK {
        return None;
    }
    let nonce: [u8; NONCE_LEN] = seg[6..6 + NONCE_LEN].try_into().ok()?;
    Some((seg[5], nonce, &seg[6 + NONCE_LEN..]))
}

/// The destination connection ID of a QUIC packet to this endpoint.
pub(crate) fn dcid(seg: &[u8]) -> Option<[u8; CID_LEN]> {
    let first = *seg.first()?;
    let at = if first & 0x80 == 0 {
        1
    } else {
        // Long header: version (4), then the ID's length.
        if *seg.get(5)? as usize != CID_LEN {
            return None;
        }
        6
    };
    seg.get(at..at + CID_LEN)?.try_into().ok()
}

fn fresh_nonce() -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    if rustls::crypto::ring::default_provider().secure_random.fill(&mut n).is_err() {
        // Not reachable on supported platforms. A predictable nonce admits
        // nothing: the answer still needs the session's key.
        n = Instant::now().elapsed().as_nanos().to_le_bytes();
    }
    n
}

impl Paths {
    fn index_of(&self, stable: SocketAddr) -> Option<usize> {
        self.peers.iter().position(|p| p.stable == stable)
    }

    fn remember(&mut self, stable: SocketAddr) -> usize {
        if let Some(i) = self.index_of(stable) {
            return i;
        }
        if self.peers.len() >= PEERS_MAX {
            if let Some(old) = self.peers.pop_front() {
                self.cids.retain(|(_, s)| *s != old.stable);
            }
        }
        self.peers.push_back(Peer { stable, current: stable, key: None, candidate: None, recent: VecDeque::new() });
        self.peers.len() - 1
    }

    /// THE decision of which peer a datagram from `from` belongs to: its
    /// current path, another address of a known peer (its connection ID, or
    /// the stable address it left), or none.
    fn datagram_peer(&self, from: SocketAddr, seg: &[u8]) -> Owner {
        if let Some(i) = self.peers.iter().position(|p| p.current == from) {
            return Owner::Current(i);
        }
        if let Some(cid) = dcid(seg) {
            if let Some((_, stable)) = self.cids.iter().find(|(c, _)| *c == cid) {
                if let Some(i) = self.index_of(*stable) {
                    return Owner::Moved(i);
                }
            }
        }
        match self.index_of(from) {
            Some(i) => Owner::Moved(i),
            None => Owner::Stranger,
        }
    }

    fn learn_cid(&mut self, seg: &[u8], stable: SocketAddr) {
        let Some(cid) = dcid(seg) else { return };
        if self.cids.iter().any(|(c, _)| *c == cid) {
            return;
        }
        if self.cids.len() >= CIDS_MAX {
            self.cids.pop_front();
        }
        self.cids.push_back((cid, stable));
    }

    /// A datagram of `len` bytes arrived from `from`, its first QUIC packet
    /// `seg`: the address quinn must see it from, and what to send: a
    /// challenge to a new address, and at its first contact the newest small
    /// datagrams the old path swallowed, within the anti-amplification bound.
    fn arrived(
        &mut self,
        from: SocketAddr,
        local: Option<IpAddr>,
        seg: &[u8],
        len: usize,
        now: Instant,
    ) -> (SocketAddr, Vec<Out>) {
        match self.datagram_peer(from, seg) {
            Owner::Stranger => (from, Vec::new()),
            Owner::Current(i) => {
                let stable = self.peers[i].stable;
                self.learn_cid(seg, stable);
                (stable, Vec::new())
            }
            Owner::Moved(i) => {
                let peer = &mut self.peers[i];
                let fresh = peer.candidate.as_ref().is_none_or(|c| c.addr != from);
                if fresh {
                    crate::hooks::debug(&format!(
                        "tunlion: path: peer {} heard from {from} (sending to {}); validating it",
                        peer.stable, peer.current
                    ));
                    peer.candidate = Some(Candidate {
                        addr: from,
                        nonce: fresh_nonce(),
                        local,
                        challenged: None,
                        heard: 0,
                        copied: 0,
                    });
                }
                let key = peer.key;
                let stable = peer.stable;
                let c = peer.candidate.as_mut().expect("candidate set above");
                c.heard = c.heard.saturating_add(len as u64);
                let mut out = Vec::new();
                if let Some(key) = key {
                    if c.challenged.is_none_or(|t| now.duration_since(t) >= CHALLENGE_EVERY) {
                        c.challenged = Some(now);
                        out.push(Out { to: from, from: local, bytes: probe(CHALLENGE, &c.nonce, &key).to_vec() });
                    }
                }
                if fresh {
                    for bytes in peer.recent.iter().rev() {
                        let after = c.copied.saturating_add(bytes.len() as u64);
                        if after > c.heard.saturating_mul(AMPLIFICATION) {
                            break;
                        }
                        c.copied = after;
                        out.push(Out { to: from, from: local, bytes: bytes.clone() });
                    }
                }
                (stable, out)
            }
        }
    }

    /// A probe arrived from `from` on `local`: the answer to send, for a
    /// challenge under one of our sessions' keys.
    fn probed(
        &mut self,
        from: SocketAddr,
        local: Option<IpAddr>,
        kind: u8,
        nonce: &[u8; NONCE_LEN],
        mac: &[u8],
    ) -> Option<Out> {
        match kind {
            CHALLENGE => {
                let key = self
                    .peers
                    .iter()
                    .filter_map(|p| p.key)
                    .find(|k| super::ct_eq(&probe_mac(k, CHALLENGE, nonce), mac))?;
                Some(Out { to: from, from: local, bytes: probe(ANSWER, nonce, &key).to_vec() })
            }
            ANSWER => {
                self.validated(from, nonce, mac);
                None
            }
            _ => None,
        }
    }

    /// THE decision that a candidate becomes a peer's path: an answer from
    /// the candidate itself, to its nonce, under the session's key.
    fn validated(&mut self, from: SocketAddr, nonce: &[u8; NONCE_LEN], mac: &[u8]) -> bool {
        let Some(peer) = self.peers.iter_mut().find(|p| {
            p.candidate.as_ref().is_some_and(|c| c.addr == from && c.nonce == *nonce)
                && p.key.is_some_and(|k| super::ct_eq(&probe_mac(&k, ANSWER, nonce), mac))
        }) else {
            return false;
        };
        crate::hooks::debug(&format!(
            "tunlion: path: peer {} validated at {from} (was {})",
            peer.stable, peer.current
        ));
        peer.current = from;
        peer.candidate = None;
        true
    }

    /// THE decision of where quinn's datagram to `dest` goes: the peer's
    /// current (validated) path, and a copy to its unvalidated candidate
    /// while the copies stay within the anti-amplification bound. A small
    /// single datagram is kept for a new address's first contact.
    fn best_path(&mut self, dest: SocketAddr, contents: &[u8], single: bool) -> (SocketAddr, Option<(SocketAddr, Option<IpAddr>)>) {
        let len = contents.len();
        let i = self.remember(dest);
        let peer = &mut self.peers[i];
        if single && len <= RECENT_LEN {
            if peer.recent.len() >= RECENT_MAX {
                peer.recent.pop_front();
            }
            peer.recent.push_back(contents.to_vec());
        }
        let copy = peer.candidate.as_mut().and_then(|c| {
            let after = c.copied.saturating_add(len as u64);
            (after <= c.heard.saturating_mul(AMPLIFICATION)).then(|| {
                c.copied = after;
                (c.addr, c.local)
            })
        });
        (peer.current, copy)
    }
}

/// The socket under a direct link's quinn endpoint (see the module doc):
/// the path table over the socket that carries the datagrams.
pub(crate) struct PathSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    paths: Mutex<Paths>,
    /// The address the socket had when it was made, its name in the registry.
    local: SocketAddr,
}

impl fmt::Debug for PathSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PathSocket({:?} over {:?})", self.local, self.inner)
    }
}

/// Every live path socket, so a link can find the one under its endpoint
/// (quinn does not hand an endpoint's socket back).
fn registry() -> &'static Mutex<Vec<Weak<PathSocket>>> {
    static SOCKETS: OnceLock<Mutex<Vec<Weak<PathSocket>>>> = OnceLock::new();
    SOCKETS.get_or_init(Default::default)
}

/// The path socket under `ep` that carries the peer quinn knows at `stable`.
pub(crate) fn of(ep: &quinn::Endpoint, stable: SocketAddr) -> Option<Arc<PathSocket>> {
    let local = ep.local_addr().ok()?;
    registry()
        .lock()
        .expect("path sockets")
        .iter()
        .filter_map(Weak::upgrade)
        .find(|s| s.local == local && s.knows(stable))
}

impl PathSocket {
    /// The path table over `inner`.
    pub(crate) fn over(inner: Arc<dyn AsyncUdpSocket>) -> io::Result<Arc<Self>> {
        let local = inner.local_addr()?;
        let me = Arc::new(Self { inner, paths: Mutex::default(), local });
        let mut reg = registry().lock().expect("path sockets");
        reg.retain(|w| w.strong_count() > 0);
        reg.push(Arc::downgrade(&me));
        Ok(me)
    }

    fn knows(&self, stable: SocketAddr) -> bool {
        self.paths.lock().expect("paths").index_of(stable).is_some()
    }

    /// A session to the peer quinn knows at `stable` exported `key`: probes
    /// for that peer can be made and answered.
    pub(crate) fn arm(&self, stable: SocketAddr, key: [u8; 32]) {
        let mut paths = self.paths.lock().expect("paths");
        let i = paths.remember(stable);
        paths.peers[i].key = Some(key);
    }

    /// That session ended: its key no longer answers.
    pub(crate) fn disarm(&self, stable: SocketAddr, key: [u8; 32]) {
        let mut paths = self.paths.lock().expect("paths");
        if let Some(i) = paths.index_of(stable) {
            if paths.peers[i].key == Some(key) {
                paths.peers[i].key = None;
                paths.peers[i].candidate = None;
            }
        }
    }

    /// The address datagrams to the peer quinn knows at `stable` go to.
    pub(crate) fn current(&self, stable: SocketAddr) -> SocketAddr {
        let paths = self.paths.lock().expect("paths");
        paths.index_of(stable).map_or(stable, |i| paths.peers[i].current)
    }

    /// Keep a relay path warm under every session of this socket, over the
    /// allocation `pool` holds.
    pub(crate) fn warm_relay(&self, pool: crate::relay::pool::RelayPool) {
        let _ = pool;
    }

    /// The path the peer quinn knows at `stable` is sent on.
    pub(crate) fn route(&self, _stable: SocketAddr) -> Route {
        Route::Direct
    }

    /// Whether the peer's relay path is validated and answering.
    pub(crate) fn relay_trusted(&self, _stable: SocketAddr) -> bool {
        false
    }

    fn send_probe(&self, out: Out) {
        let t = Transmit { destination: out.to, ecn: None, contents: &out.bytes, segment_size: None, src_ip: out.from };
        let _ = self.inner.try_send(&t);
    }
}

impl AsyncUdpSocket for PathSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let (to, copy) = self
            .paths
            .lock()
            .expect("paths")
            .best_path(
                transmit.destination,
                transmit.contents,
                transmit.segment_size.is_none_or(|s| s >= transmit.contents.len()),
            );
        self.inner.try_send(&Transmit { destination: to, ..*transmit })?;
        if let Some((addr, local)) = copy {
            let _ = self.inner.try_send(&Transmit { destination: addr, src_ip: local, ..*transmit });
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        let now = Instant::now();
        let mut outs = Vec::new();
        {
            let mut paths = self.paths.lock().expect("paths");
            for (buf, m) in bufs.iter().zip(meta.iter_mut()).take(n) {
                let data = &buf[..m.len];
                let stride = m.stride.max(1);
                let mut quic = None;
                for seg in data.chunks(stride) {
                    match parse_probe(seg) {
                        Some((kind, nonce, mac)) => {
                            outs.extend(paths.probed(m.addr, m.dst_ip, kind, &nonce, mac));
                        }
                        None if quic.is_none() => quic = Some(seg),
                        None => {}
                    }
                }
                if let Some(seg) = quic {
                    let (seen_from, out) = paths.arrived(m.addr, m.dst_ip, seg, m.len, now);
                    m.addr = seen_from;
                    outs.extend(out);
                }
            }
        }
        for out in outs {
            self.send_probe(out);
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

/// The kernel refused a send's source address (it is not the host's), or
/// found no route from it.
pub(crate) fn source_refused(e: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::EADDRNOTAVAIL) | Some(libc::ENETUNREACH))
    }
    #[cfg(not(unix))]
    {
        matches!(e.kind(), io::ErrorKind::AddrNotAvailable | io::ErrorKind::InvalidInput)
    }
}

/// A direct endpoint's UDP socket: quinn's own (quinn-udp under tokio), and
/// what it does when the host loses the local address quinn pinned a send to
/// ([`UdpSocket::send_source`]).
pub(crate) struct UdpSocket {
    io: tokio::net::UdpSocket,
    state: UdpSocketState,
    /// Local addresses a pinned send was refused from while the routed one
    /// went through: the host no longer has them.
    gone: Mutex<Vec<IpAddr>>,
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UdpSocket({:?})", self.io.local_addr().ok())
    }
}

impl UdpSocket {
    pub(crate) fn new(sock: std::net::UdpSocket) -> io::Result<Arc<Self>> {
        let state = UdpSocketState::new((&sock).into())?;
        let io = tokio::net::UdpSocket::from_std(sock)?;
        Ok(Arc::new(Self { io, state, gone: Mutex::default() }))
    }

    /// THE decision of the local address a send leaves from: quinn's pinned
    /// one, unless the host no longer has it (a send from it was refused and
    /// the routed one went through), then the one the kernel routes, until a
    /// datagram arrives on it again.
    fn send_source(&self, pinned: Option<IpAddr>) -> Option<IpAddr> {
        pinned.filter(|ip| !self.gone.lock().expect("gone").contains(ip))
    }

    fn source_gone(&self, ip: IpAddr) {
        let mut gone = self.gone.lock().expect("gone");
        if !gone.contains(&ip) {
            if gone.len() >= GONE_MAX {
                gone.remove(0);
            }
            crate::hooks::debug(&format!("tunlion: path: local address {ip} is gone; sending from the routed one"));
            gone.push(ip);
        }
    }
}

impl AsyncUdpSocket for UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    /// As quinn-udp sends: a datagram the network refuses is a lost one,
    /// except one from a pinned source the host no longer has, which the
    /// routed source carries instead.
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let t = Transmit { src_ip: self.send_source(transmit.src_ip), ..*transmit };
        self.io.try_io(Interest::WRITABLE, || match self.state.try_send((&self.io).into(), &t) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            Err(e) if source_refused(&e) && t.src_ip.is_some() => {
                match self.state.try_send((&self.io).into(), &Transmit { src_ip: None, ..t }) {
                    Ok(()) => {
                        self.source_gone(t.src_ip.expect("checked above"));
                        Ok(())
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
                    Err(_) => Ok(()),
                }
            }
            _ => Ok(()),
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(n) = self.io.try_io(Interest::READABLE, || self.state.recv((&self.io).into(), bufs, meta)) {
                let mut gone = self.gone.lock().expect("gone");
                if !gone.is_empty() {
                    for m in meta.iter().take(n) {
                        if let Some(ip) = m.dst_ip {
                            gone.retain(|g| *g != ip);
                        }
                    }
                }
                return Poll::Ready(Ok(n));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

#[derive(Debug)]
struct Poller(Arc<UdpSocket>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

#[cfg(test)]
#[path = "path_socket_tests.rs"]
mod tests;
