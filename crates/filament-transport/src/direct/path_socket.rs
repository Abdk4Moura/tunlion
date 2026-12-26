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
//! - **The warm relay** (design 6.2, 6.3; owner decisions 3 and 7). A
//!   session's second path is our relay allocation to the peer's relayed
//!   address, under the same QUIC connection: a view of the allocation is
//!   one more socket of this path socket ([`PathSocket::warm_relay`]). Each
//!   end announces its relayed address in a MACed probe; the other end makes
//!   the view and challenges it. Every [`PROBE_EVERY`] each path of a session
//!   is challenged, and an answer, however late, trusts it for [`TRUST_FOR`]
//!   ([`Trust::path_trusted`]). A path is trusted, suspect or failed
//!   ([`Trust::path_state`]): suspect at the first sign it stopped carrying
//!   (a challenge unanswered for three of its lowest recent round trips, or
//!   the connection's data on it unacknowledged for 1 PTO) until it answers
//!   again; failed when its trust lapses or the connection's data on it
//!   stalled for 3 PTO. [`best_path`] sends on the direct path while it is
//!   trusted, on both while it is suspect (so a merely slow path loses
//!   nothing, and a dead one costs one probe timeout, not a trust window),
//!   on the relay when the direct path failed and the relay answers, and on
//!   both when neither is trusted. A switch is a path event: no handshake, no new link, and
//!   the connection's liveness (its idle timer, its heartbeats) is the
//!   session's, carried by whichever path answers. A failed path is
//!   trusted again only by an answer to a challenge asked since it failed
//!   ([`Trust::failed_since`]). The session settling on another path tells
//!   the connection its path changed (quinn's `Connection::path_changed`,
//!   RFC 9000 9.4, [`Paths::rerouted`]): a fresh congestion controller and
//!   RTT estimator for the new path, and what the old one swallowed sent
//!   again at once, not counted against the new path and not a congestion
//!   signal there. Sending on both while the direct path is suspect is not
//!   settling elsewhere: the direct path keeps its congestion state.
//!
//! - **A session born over the relay** (`PathSocket::over_view`) rides
//!   the relay view it was born on as its relay path, with no direct path
//!   until one validates; the endpoint's own socket is a UDP socket all the
//!   same. A rotation of our allocation (a new one made before the old is
//!   released, `relay::pool`) is a path change: the relay path moves to the
//!   new allocation and the old one is let go of ([`PathSocket::warm_relay`]),
//!   and the peer, hearing us from the new relayed address and told it in a
//!   MACed announce, moves its own. Never a session end.
//! - **What a path is trusted for.** A path is trusted only for what it is
//!   proven to carry, and liveness is proven small ([`Trust::probe_len`]): a
//!   size proof, a challenge as long as the session's current datagram
//!   ([`proving_len`]) padded as PLPMTUD probes are (RFC 8899 4.1), and its
//!   answer as long, is asked when the path is validated, when it returns
//!   after it failed, and when the session's datagram grows; every other
//!   challenge is a bare probe. An MTU black hole that passes small
//!   datagrams and drops full-size ones stalls the session's data on it,
//!   which fails the path, and only a size proof trusts it again.
//!
//! Probes are datagrams with the QUIC fixed bit clear. The endpoint does not
//! grease that bit (`bind_endpoint`), so no QUIC packet to it has it clear and
//! quinn drops any probe it is handed as malformed, without an answer.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::task::{ready, Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;

use super::queue_bound::{allowed_queue, RecentMin};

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
/// The sender's relayed address, for the peer's relay path to it.
const RELAYED: u8 = 3;
/// The sender's direct addresses, for the peer to challenge (design step 4).
const CANDIDATES: u8 = 4;
/// The sender's direct path to us stalled ([`Paths::evidence`]): it is the
/// same network path as ours to it.
const DIRECT_STALLED: u8 = 5;
/// The most direct addresses one announce carries.
const CANDIDATES_MAX: usize = 8;
const NONCE_LEN: usize = 16;
const MAC_LEN: usize = 32;
const PROBE_LEN: usize = 1 + PROBE_MARK.len() + 1 + NONCE_LEN + MAC_LEN;
/// An address in a probe: the IPv6 (or v4-mapped) address and the port.
const ADDR_LEN: usize = 18;
/// Every path of a session is challenged this often: the link heartbeat's
/// beat (`filament_proto::link_liveness`).
pub(crate) const PROBE_EVERY: Duration = Duration::from_secs(2);
/// An answer trusts its path this long (Tailscale's `trustUDPAddrDuration`):
/// three challenges, so one lost answer or a queue that grew by a few
/// seconds does not move the session.
pub const TRUST_FOR: Duration = Duration::from_millis(6_500);
/// A challenge unanswered for this many of its path's windowed minimum round
/// trips makes the path suspect ([`Trust::path_state`]). The queue bound
/// keeps a link's own queue within one base round trip (`queue_bound`,
/// `allowed_queue`, never under the delay an end adds before it answers),
/// so an answer comes within two; the third is to spare.
const SUSPECT_RTTS: u32 = 3;
/// Challenges a path remembers, so an answer that comes late (a slow path,
/// not a dead one) still counts: [`TRUST_FOR`] and more of [`PROBE_EVERY`]s.
const ASKED_MAX: usize = 8;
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

/// Which of the path socket's sockets a path is on.
type Slot = usize;
/// The endpoint's own socket: the direct path.
const PRIMARY: Slot = 0;

/// Which path a peer's datagrams go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Direct,
    Relay,
    /// The direct path is suspect, or neither is trusted: both carry them.
    Both,
}

/// What a path is to the session now ([`Trust::path_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathState {
    /// Answering: trusted, and nothing says it stopped.
    Trusted,
    /// Still trusted, but a sign says it may have stopped carrying: a
    /// challenge unanswered for [`SUSPECT_RTTS`] times its lowest recent
    /// round trip, or the connection's data on it overdue for 1 PTO. Until
    /// it answers a challenge asked since.
    Suspect,
    /// Not trusted: silent for [`TRUST_FOR`], never validated, or its data
    /// stalled for 3 PTO.
    Failed,
}

/// THE decision of which path carries a session's datagrams: the direct
/// path while it is trusted and answering; both while it is suspect, so the
/// session is carried whether or not it stopped, and a merely slow path
/// loses nothing; the relay path when the direct one failed and the relay
/// answers; both when neither is trusted (as Tailscale's `addrForSendLocked`
/// sends to the UDP address and DERP both). `relay` is the relay path's
/// state, `None` without one.
pub(crate) fn best_path(direct: PathState, relay: Option<PathState>) -> Route {
    match (direct, relay) {
        (_, None) | (PathState::Trusted, _) => Route::Direct,
        (PathState::Failed, Some(PathState::Trusted)) => Route::Relay,
        (PathState::Suspect, _) | (PathState::Failed, Some(_)) => Route::Both,
    }
}

/// THE decision that a session's path announce (our relayed address, our
/// direct addresses) also goes through signaling, to the peer's current
/// sid: only when no path of the session can carry it, none trusted or
/// suspect (`direct`, `relay`: each path's state, `None` without one).
/// The announce is MACed under the session's key as the in-band one is,
/// so the server and other members can neither forge nor read it, and the
/// peer takes it as it takes an in-band announce: a candidate, validated
/// before bulk goes there (owner, 2026-12-26). When both ends' allocations
/// are remade at once (a TURN server restart) and no direct path answers,
/// the announce that tells each end the other's new relayed address has
/// no path to ride: before, the session stayed silent for good.
pub(crate) fn announce_through_signaling(direct: Option<PathState>, relay: Option<PathState>) -> bool {
    let carries = |s: Option<PathState>| matches!(s, Some(PathState::Trusted | PathState::Suspect));
    !carries(direct) && !carries(relay)
}

/// THE decision of how long a challenge (and so its answer) is: the
/// session's current datagram size, `session` (quinn's path MTU, the UDP
/// payload its full-size packets fill), never shorter than a bare probe. A
/// path answering only short probes is not proven to carry the session.
pub(crate) fn proving_len(session: u16) -> usize {
    (session as usize).max(PROBE_LEN)
}

/// What one probe round puts on a path ([`Trust::round_probes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RoundProbes {
    /// The path's own challenge.
    challenge: bool,
    /// Announces on it, and challenges to the peer's other direct addresses
    /// over it.
    announce: bool,
}

/// A path's trust: the challenges out on it, until when its last answer
/// vouches for it, and how long its answers take.
#[derive(Default)]
struct Trust {
    until: Option<Instant>,
    /// Each challenge out on the path, when it was asked, and whether it
    /// was a size proof ([`Trust::probe_len`]).
    asked: VecDeque<([u8; NONCE_LEN], Instant, bool)>,
    /// The longest size proof asked of the path since it last failed.
    size_asked: usize,
    /// The round trips of its answers, for their windowed minimum.
    rtts: RecentMin,
    /// The lowest round trip of the answers within [`TRUST_FOR`] of the
    /// last one (the answers that vouch for the path now).
    min_rtt: Option<Duration>,
    /// When the newest challenge answered so far was asked: a challenge
    /// asked later and still unanswered is the one the path owes.
    answered_asked: Option<Instant>,
    /// When the connection said the path's data was overdue ([`Paths::evidence`]),
    /// until the path answers a challenge asked since.
    overdue: Option<Instant>,
    /// When the connection said the path's data stalled ([`Paths::evidence`]),
    /// until the path answers a challenge asked since.
    stalled: Option<Instant>,
}

impl Trust {
    /// Whether a path is trusted: an answer to one of our challenges on it
    /// arrived within [`TRUST_FOR`], and its data did not stall since. A
    /// slow path's late answer counts as much as a fast one's.
    fn path_trusted(&self, now: Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    /// THE decision of what a path is to its session now: failed when it
    /// is not trusted ([`Trust::path_trusted`]); suspect when the
    /// connection's data on it is overdue, or when the oldest challenge
    /// asked since its last answered one is unanswered for [`SUSPECT_RTTS`]
    /// times its windowed minimum round trip ([`Trust::suspect_at`]; the
    /// queue bound keeps the link's own queue near one base round trip, so
    /// that minimum is the path's, not its queue's); trusted otherwise.
    fn path_state(&self, now: Instant) -> PathState {
        if !self.path_trusted(now) {
            return PathState::Failed;
        }
        if self.overdue.is_some() || self.suspect_at().is_some_and(|at| at <= now) {
            return PathState::Suspect;
        }
        PathState::Trusted
    }

    /// When the challenge the path owes makes it suspect: asked
    /// [`SUSPECT_RTTS`] windowed minimum round trips ago, each at least
    /// the delay an end may add before it answers (`allowed_queue`).
    fn suspect_at(&self) -> Option<Instant> {
        let min = self.min_rtt?;
        let (_, asked, _) = self.asked.iter().find(|(_, at, _)| self.answered_asked.is_none_or(|a| *at > a))?;
        Some(*asked + allowed_queue(min) * SUSPECT_RTTS)
    }

    /// The connection's data on the path is overdue or stalled
    /// ([`Paths::evidence`]): the path is congested until it answers a
    /// challenge asked since.
    fn congested(&self) -> bool {
        self.overdue.is_some() || self.stalled.is_some()
    }

    /// A challenge to the path is still out that could still trust it:
    /// asked within [`TRUST_FOR`], newer than the last one it answered, and
    /// not before the path last failed ([`Trust::failed_since`]: an answer
    /// to one asked earlier never trusts it again).
    fn probe_outstanding(&self, now: Instant) -> bool {
        let failed = self.failed_since(now);
        self.asked.iter().any(|(_, at, _)| {
            now.saturating_duration_since(*at) < TRUST_FOR
                && self.answered_asked.is_none_or(|a| *at > a)
                && failed.is_none_or(|f| *at >= f)
        })
    }

    /// THE decision of what a probe round puts on a path (`round`): the
    /// path's own challenge only while none to it is outstanding, so a slow
    /// or silent path holds at most one challenge at a time; announces, and
    /// challenges to the peer's other direct addresses, never while the
    /// path is congested. Probes go outside quinn's congestion control, so
    /// what they put on a path must stay small beside the data and never
    /// grow with the congestion: every round's full share on a congested
    /// 64 kbit/s path was about a third of it (slow-link run 19). The
    /// connection's evidence still asks its own challenge at once
    /// (`Paths::evidence`).
    fn round_probes(&self, now: Instant) -> RoundProbes {
        RoundProbes { challenge: !self.probe_outstanding(now), announce: !self.congested() }
    }

    /// THE decision of how long the path's next challenge is (PLPMTUD,
    /// RFC 8899 4.1): a size proof, as long as the session's datagrams
    /// (`session`, [`proving_len`]), when the path is not trusted (its
    /// validation, or its return after it failed: a data stall is how a
    /// black hole shows, and it fails the path) or when the session's
    /// datagram grew past the longest proof asked of it since; a bare probe
    /// otherwise. Liveness is proven small: a full-size challenge and answer
    /// on each path every [`PROBE_EVERY`] cost a 64 kbit/s link two fifths
    /// of itself. A path stays trusted for the size until a stall fails it.
    fn probe_len(&self, now: Instant, session: u16) -> usize {
        let full = proving_len(session);
        if !self.path_trusted(now) || full > self.size_asked {
            full
        } else {
            PROBE_LEN
        }
    }

    /// The path's next challenge, asked at `now`, as long as
    /// [`Trust::probe_len`] decides: its nonce and length.
    fn challenge(&mut self, now: Instant, session: u16) -> ([u8; NONCE_LEN], usize) {
        let len = self.probe_len(now, session);
        let sized = len == proving_len(session);
        (self.ask_len(now, len, sized), len)
    }

    /// A size proof asked at `now` (a test's challenge).
    #[cfg(test)]
    fn ask(&mut self, now: Instant) -> [u8; NONCE_LEN] {
        self.ask_len(now, 0, true)
    }

    /// A new challenge for the path, `len` bytes long, asked at `now`;
    /// `sized` when it proves the session's datagram size.
    fn ask_len(&mut self, now: Instant, len: usize, sized: bool) -> [u8; NONCE_LEN] {
        let nonce = fresh_nonce();
        if self.asked.len() >= ASKED_MAX {
            self.asked.pop_front();
        }
        self.asked.push_back((nonce, now, sized));
        if sized {
            self.size_asked = self.size_asked.max(len);
        }
        nonce
    }

    /// The answer to `nonce` arrived on the path: trusted from now, if it
    /// was one of ours, its round trip noted, and the path no longer owes
    /// it or any challenge asked before it.
    fn answered(&mut self, nonce: &[u8; NONCE_LEN], now: Instant) -> bool {
        let Some(i) = self.asked.iter().position(|(n, _, _)| n == nonce) else { return false };
        let (_, asked, sized) = self.asked.remove(i).expect("found above");
        if self.failed_since(now).is_some_and(|f| asked < f) {
            return false;
        }
        // A path not trusted now is trusted only by a size proof
        // ([`Trust::probe_len`]): a black hole answers small probes.
        if !sized && !self.path_trusted(now) {
            return false;
        }
        self.rtts.push(now, now.saturating_duration_since(asked));
        self.min_rtt = self.rtts.min(now, TRUST_FOR);
        self.answered_asked = Some(self.answered_asked.map_or(asked, |a| a.max(asked)));
        if self.overdue.is_some_and(|o| asked >= o) {
            self.overdue = None;
        }
        self.proven(now);
        true
    }

    /// The path proved itself now (an answer, or the handshake on it).
    fn proven(&mut self, now: Instant) {
        self.until = Some(now + TRUST_FOR);
        self.stalled = None;
    }

    /// Since when the path is failed: its data stalled, or its trust
    /// lapsed. `None` while it is trusted, and for a path never trusted
    /// (any answer of ours validates that one). THE guard of the return
    /// from failed: an answer trusts the path again only if its challenge
    /// was asked since ([`Trust::answered`]), as an answer ends a suspicion
    /// only if asked since the sign. An answer that sat in a queue in front
    /// of the path through a cut says nothing about the path now.
    fn failed_since(&self, now: Instant) -> Option<Instant> {
        match self.until {
            Some(u) if now >= u => Some(u),
            Some(_) => None,
            None => self.stalled,
        }
    }

    /// The connection's data on the path is overdue ([`Paths::evidence`]):
    /// suspect until it answers a challenge asked from `now` on.
    fn suspected(&mut self, now: Instant) {
        self.overdue.get_or_insert(now);
    }

    /// The path's data stalled at `now` ([`Paths::evidence`]): trusted
    /// again only by an answer to a challenge asked from `now` on
    /// ([`Trust::failed_since`]).
    fn failed(&mut self, now: Instant) {
        self.until = None;
        self.overdue = None;
        self.stalled = Some(now);
        self.size_asked = 0;
    }
}

/// A session's relay path: our allocation to the peer's relayed address.
struct Relay {
    /// The peer's relayed address, from its announce (or the address a
    /// session born over the relay was born to).
    theirs: SocketAddr,
    /// The slot of the view of our allocation that carries the path, the
    /// peer address it was made for, and the allocation (the view in the
    /// slot keeps it alive).
    view: Option<(Slot, SocketAddr, Weak<crate::relay::socket::RelaySocket>)>,
    trust: Trust,
    /// Views of our earlier allocations (a rotation), newest last: they
    /// still receive what the peer sends there, and keep the allocation
    /// alive, until the peer is heard on `view` ([`Relay::heard`]). The peer
    /// learns our new relayed address from an announce, and may send to the
    /// old one until it has; when both ends rotate at once, each end's
    /// announce reaches the other only through the old allocation.
    leaving: Vec<Slot>,
    /// The peer was heard on `view` since it was made.
    heard: bool,
}

/// The earlier allocations' views one relay path keeps receiving on.
const LEAVING_MAX: usize = 2;

impl Relay {
    fn new(theirs: SocketAddr, view: Option<(Slot, SocketAddr, Weak<crate::relay::socket::RelaySocket>)>) -> Self {
        Relay { theirs, view, trust: Trust::default(), leaving: Vec::new(), heard: false }
    }
}
/// A peer as this socket knows it.
struct Peer {
    /// The address quinn knows the peer by.
    stable: SocketAddr,
    /// Where its datagrams go on the direct path (our own socket): a
    /// validated address. None for a session born over the relay until a
    /// direct address validates.
    current: Option<SocketAddr>,
    /// The probe key, once a session over this socket exported it.
    key: Option<[u8; 32]>,
    /// The session's current datagram size, as its connection last said
    /// ([`proving_len`]); 0 until it did.
    size: u16,
    /// A new address the peer was heard from, until it validates.
    candidate: Option<Candidate>,
    /// The direct addresses the peer announced, each with the nonce of the
    /// challenges out to it from our own socket, while the session has no trusted direct
    /// path ([`Paths::validated`] makes the one that answers its path).
    learned: Vec<(SocketAddr, [u8; NONCE_LEN])>,
    /// The newest small datagrams quinn sent the peer, oldest first.
    recent: VecDeque<Vec<u8>>,
    /// The session's path announces owed to signaling: the last probe
    /// round's, while no path carries them ([`announce_through_signaling`]).
    owed: Vec<Vec<u8>>,
    /// Woken when the path the session settles on changes ([`Paths::rerouted`]):
    /// the session's connection is told its path changed
    /// (`direct::arm_path_probes`).
    changed: Arc<tokio::sync::Notify>,
    /// The direct path's (`current`) trust.
    direct: Trust,
    /// The warm relay path, once the peer announced its relayed address.
    relay: Option<Relay>,
    /// The route its datagrams took last ([`best_path`]).
    route: Route,
    /// The network path the session settled on last ([`Peer::settled_on`]).
    settled: NetworkPath,
}

/// A network path a session's datagrams take: the socket and the IP it
/// sends to. A port is not part of it: a port-only change is a NAT
/// rebinding of the same path (RFC 9000 9.4 keeps its congestion state).
type NetworkPath = Option<(Slot, IpAddr)>;

impl Peer {
    fn route_now(&self, now: Instant) -> Route {
        let (direct, relay) = self.path_states(now);
        best_path(direct.unwrap_or(PathState::Failed), relay)
    }

    /// Each path's state now ([`Trust::path_state`]): the direct path's,
    /// the relay path's, `None` for a path the session does not have.
    fn path_states(&self, now: Instant) -> (Option<PathState>, Option<PathState>) {
        let relay = self.relay.as_ref().filter(|r| r.view.is_some()).map(|r| r.trust.path_state(now));
        let direct = self.current.map(|_| self.direct.path_state(now));
        (direct, relay)
    }

    /// The relay path's slot and address, once it has a view.
    fn relay_path(&self) -> Option<(Slot, SocketAddr)> {
        self.relay.as_ref().and_then(|r| r.view.as_ref().map(|(slot, _, _)| (*slot, r.theirs)))
    }

    /// The network path the session is settled on with `route`: the one
    /// path its datagrams go on. `None` while they go on two: a suspect
    /// path still carries, so sending on both is a hedge, not a new path,
    /// and the session stays settled where it was.
    fn settled_on(&self, route: Route) -> Option<NetworkPath> {
        match self.targets(route) {
            [one, None] => Some(one.map(|(slot, to)| (slot, to.ip()))),
            [_, Some(_)] => None,
        }
    }

    /// Where datagrams on `route` go: (slot, address), the first set
    /// whenever the session has a path.
    fn targets(&self, route: Route) -> [Option<(Slot, SocketAddr)>; 2] {
        let direct = self.current.map(|c| (PRIMARY, c));
        match (route, self.relay_path()) {
            (Route::Direct, _) | (_, None) => [direct, None],
            (Route::Relay, Some(r)) => [Some(r), None],
            (Route::Both, Some(r)) => match direct {
                Some(d) => [Some(d), Some(r)],
                None => [Some(r), None],
            },
        }
    }
}

struct Candidate {
    /// The socket it was heard on: our own, or a relay view.
    slot: Slot,
    addr: SocketAddr,
    nonce: [u8; NONCE_LEN],
    /// Our local address the candidate's datagrams arrived on.
    local: Option<IpAddr>,
    challenged: Option<Instant>,
    heard: u64,
    copied: u64,
}

/// Where a datagram from some address belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// The peer's current path.
    Current(usize),
    /// Another address of the peer (by connection ID, or its old stable one).
    Moved(usize),
    /// Not a peer of this socket (a new connection, or unknown).
    Stranger,
}

/// The connection's evidence about the path its data rides ([`Paths::evidence`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Evidence {
    /// In-flight data with no ack progress for 1 PTO: the path is suspect.
    Overdue,
    /// In-flight data with no ack progress for 3 PTO: the path failed.
    Stalled,
    /// The peer's direct path to us stalled, told under the session key.
    PeersDirectStalled,
}

/// A probe to write once the table's lock is released.
struct Out {
    slot: Slot,
    to: SocketAddr,
    from: Option<IpAddr>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Paths {
    peers: VecDeque<Peer>,
    cids: VecDeque<([u8; CID_LEN], SocketAddr)>,
    /// The relay view a session born over the relay rides, and its
    /// allocation: an endpoint made over a view (`PathSocket::over_view`).
    born: Option<(Slot, Weak<crate::relay::socket::RelaySocket>)>,
    /// Our own direct addresses, announced to every session's peer.
    ours: Vec<SocketAddr>,
}

fn probe_mac(key: &[u8; 32], kind: u8, nonce: &[u8; NONCE_LEN]) -> [u8; MAC_LEN] {
    probe_mac_with(key, kind, nonce, &[])
}

fn probe_mac_with(key: &[u8; 32], kind: u8, nonce: &[u8; NONCE_LEN], body: &[u8]) -> [u8; MAC_LEN] {
    let mut msg = Vec::with_capacity(1 + NONCE_LEN + body.len());
    msg.push(kind);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(body);
    super::hmac_sha256_raw(key, &msg)
}

/// A probe padded with zeros to `len` bytes (a bare one when `len` is
/// shorter): the padding follows the MAC, which covers kind, nonce and body.
fn probe(kind: u8, nonce: &[u8; NONCE_LEN], key: &[u8; 32], len: usize) -> Vec<u8> {
    let mut b = probe_with(kind, nonce, &[], key);
    if b.len() < len {
        b.resize(len, 0);
    }
    b
}

/// A probe carrying `body` between its nonce and its MAC.
fn probe_with(kind: u8, nonce: &[u8; NONCE_LEN], body: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(PROBE_LEN + body.len());
    b.push(PROBE_FIRST);
    b.extend_from_slice(PROBE_MARK);
    b.push(kind);
    b.extend_from_slice(nonce);
    b.extend_from_slice(body);
    b.extend_from_slice(&probe_mac_with(key, kind, nonce, body));
    b
}

/// A probe's kind, nonce and MAC, or `None` for anything else.
fn parse_probe(seg: &[u8]) -> Option<(u8, [u8; NONCE_LEN], &[u8])> {
    let (kind, nonce, body, mac) = parse_probe_with(seg)?;
    body.is_empty().then_some((kind, nonce, mac))
}

/// A probe's kind, nonce, body and MAC: the plain ones, and an announce of
/// a relayed address. Whatever follows the MAC is padding ([`proving_len`]).
fn parse_probe_with(seg: &[u8]) -> Option<(u8, [u8; NONCE_LEN], &[u8], &[u8])> {
    if seg.len() < PROBE_LEN || seg[0] != PROBE_FIRST || &seg[1..5] != PROBE_MARK {
        return None;
    }
    let body_len = match seg[5] {
        RELAYED => ADDR_LEN,
        CANDIDATES => 1 + ADDR_LEN * usize::from(*seg.get(6 + NONCE_LEN)?).min(CANDIDATES_MAX),
        _ => 0,
    };
    if seg.len() < PROBE_LEN + body_len {
        return None;
    }
    let nonce: [u8; NONCE_LEN] = seg[6..6 + NONCE_LEN].try_into().ok()?;
    let body_at = 6 + NONCE_LEN;
    let mac_at = body_at + body_len;
    Some((seg[5], nonce, &seg[body_at..mac_at], &seg[mac_at..mac_at + MAC_LEN]))
}

fn addr_bytes(a: SocketAddr) -> [u8; ADDR_LEN] {
    let ip = match a.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    let mut b = [0u8; ADDR_LEN];
    b[..16].copy_from_slice(&ip.octets());
    b[16..].copy_from_slice(&a.port().to_be_bytes());
    b
}

fn addr_from(b: &[u8]) -> Option<SocketAddr> {
    let octets: [u8; 16] = b.get(..16)?.try_into().ok()?;
    let port = u16::from_be_bytes(b.get(16..ADDR_LEN)?.try_into().ok()?);
    Some(SocketAddr::new(IpAddr::V6(octets.into()).to_canonical(), port))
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

/// The process's key for the endpoint tags in connection IDs.
fn cid_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut k = [0u8; 32];
        k[..NONCE_LEN].copy_from_slice(&fresh_nonce());
        k[NONCE_LEN..].copy_from_slice(&fresh_nonce());
        k
    })
}

/// A fresh endpoint tag: one per path socket, so per endpoint.
fn next_tag() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What hides a connection ID's tag: keyed on its random half, so an
/// observer without the process's key cannot link two IDs of one endpoint.
fn tag_mask(random: &[u8]) -> [u8; 4] {
    let m = super::hmac_sha256_raw(cid_key(), random);
    [m[0], m[1], m[2], m[3]]
}

/// The connection IDs a path socket's endpoint issues: four random bytes,
/// then the endpoint's tag under a mask keyed on them. A relay allocation
/// carrying several endpoints' links to one peer address hands each packet
/// to the endpoint whose ID it names (`relay::socket`, `Views::view_for`).
#[derive(Clone, Copy)]
pub(crate) struct TaggedCids {
    tag: u32,
}

impl quinn_proto::ConnectionIdGenerator for TaggedCids {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        let random = &fresh_nonce()[..4];
        let mask = tag_mask(random);
        let mut cid = [0u8; CID_LEN];
        cid[..4].copy_from_slice(random);
        for (i, b) in self.tag.to_be_bytes().iter().enumerate() {
            cid[4 + i] = b ^ mask[i];
        }
        quinn_proto::ConnectionId::new(&cid)
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// The endpoint tag a QUIC packet's destination connection ID carries.
pub(crate) fn cid_tag(seg: &[u8]) -> Option<u32> {
    let cid = dcid(seg)?;
    let mask = tag_mask(&cid[..4]);
    let mut tag = [0u8; 4];
    for i in 0..4 {
        tag[i] = cid[4 + i] ^ mask[i];
    }
    Some(u32::from_be_bytes(tag))
}

/// A QUIC Initial to a connection ID no endpoint of ours issued: a client
/// opening a connection (quinn's first Initial names a random 20-byte ID).
pub(crate) fn opens_connection(seg: &[u8]) -> bool {
    match seg.first() {
        // Long header, fixed bit, type Initial.
        Some(first) if first & 0xf0 == 0xc0 => seg.get(5).is_some_and(|len| *len as usize != CID_LEN),
        _ => false,
    }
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
        // A session born over the relay rides the view it was born on.
        let (current, relay, route) = match &self.born {
            Some((slot, alloc)) => (
                None,
                Some(Relay::new(stable, Some((*slot, stable, alloc.clone())))),
                Route::Relay,
            ),
            None => (Some(stable), None, Route::Direct),
        };
        let mut peer = Peer {
            stable,
            current,
            key: None,
            size: 0,
            candidate: None,
            learned: Vec::new(),
            recent: VecDeque::new(),
            owed: Vec::new(),
            changed: Arc::default(),
            direct: Trust::default(),
            relay,
            route,
            settled: None,
        };
        peer.settled = peer.settled_on(route).flatten();
        self.peers.push_back(peer);
        self.peers.len() - 1
    }

    /// THE decision of which peer a datagram from `from` belongs to: its
    /// current path, another address of a known peer (its connection ID, or
    /// the stable address it left), or none.
    fn datagram_peer(&self, slot: Slot, from: SocketAddr, seg: &[u8]) -> Owner {
        if slot != PRIMARY {
            // A packet's connection ID names its session, whichever view of
            // this socket it came through: every view of one path socket
            // serves the endpoint's one tag, so the allocation hands a
            // packet to the view that served last, which may be another
            // session's relay path or an earlier allocation's view.
            // Attributed by the view alone, it went to quinn as from that
            // view's peer, a packet for one connection handed to another.
            if let Some(i) = dcid(seg).and_then(|cid| self.cids.iter().find(|(c, _)| *c == cid)).and_then(|(_, stable)| self.index_of(*stable)) {
                let p = &self.peers[i];
                let on_path = p.relay_path() == Some((slot, from));
                let leaving = p.relay.as_ref().is_some_and(|r| r.leaving.contains(&slot));
                return if on_path || leaving { Owner::Current(i) } else { Owner::Moved(i) };
            }
            // A relay view receives only what its peer sends: from the
            // address its relay path goes to, or from a new one (the peer's
            // allocation moved or rotated).
            // A view of an earlier allocation of ours still receives the
            // peer's datagrams there, as they are (it is not a path to
            // validate: nothing is sent on it but answers).
            return match self.peers.iter().position(|p| p.relay_path().is_some_and(|(s, _)| s == slot)) {
                Some(i) if self.peers[i].relay_path() == Some((slot, from)) => Owner::Current(i),
                Some(i) => Owner::Moved(i),
                None => match self.peers.iter().position(|p| p.relay.as_ref().is_some_and(|r| r.leaving.contains(&slot))) {
                    Some(i) => Owner::Current(i),
                    None => Owner::Stranger,
                },
            };
        }
        if let Some(i) = self.peers.iter().position(|p| p.current == Some(from)) {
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

    /// Peer `i` was heard on `slot`: on its relay path's view, the peer
    /// sends to our allocation now, and the views of the earlier ones can go
    /// ([`PathSocket::reconcile_relays`]).
    fn heard_on(&mut self, i: usize, slot: Slot) {
        if let Some(r) = self.peers[i].relay.as_mut() {
            if r.view.as_ref().is_some_and(|(s, _, _)| *s == slot) {
                r.heard = true;
            }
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
        slot: Slot,
        from: SocketAddr,
        local: Option<IpAddr>,
        seg: &[u8],
        len: usize,
        now: Instant,
    ) -> (SocketAddr, Vec<Out>) {
        let owner = self.datagram_peer(slot, from, seg);
        if let Owner::Current(i) | Owner::Moved(i) = owner {
            self.heard_on(i, slot);
        }
        match owner {
            Owner::Stranger => (from, Vec::new()),
            Owner::Current(i) => {
                let stable = self.peers[i].stable;
                self.learn_cid(seg, stable);
                (stable, Vec::new())
            }
            Owner::Moved(i) => {
                let peer = &mut self.peers[i];
                let fresh = peer.candidate.as_ref().is_none_or(|c| c.addr != from || c.slot != slot);
                if fresh {
                    crate::hooks::debug(&format!(
                        "tunlion: path: peer {} heard from {from} on socket {slot} (sending to {:?}); validating it",
                        peer.stable,
                        peer.targets(peer.route)[0]
                    ));
                    peer.candidate = Some(Candidate {
                        slot,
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
                let size = peer.size;
                let c = peer.candidate.as_mut().expect("candidate set above");
                c.heard = c.heard.saturating_add(len as u64);
                let mut out = Vec::new();
                if let Some(key) = key {
                    if c.challenged.is_none_or(|t| now.duration_since(t) >= CHALLENGE_EVERY) {
                        c.challenged = Some(now);
                        let bytes = probe(CHALLENGE, &c.nonce, &key, proving_len(size));
                        out.push(Out { slot, to: from, from: local, bytes });
                    }
                }
                if fresh {
                    for bytes in peer.recent.iter().rev() {
                        let after = c.copied.saturating_add(bytes.len() as u64);
                        if after > c.heard.saturating_mul(AMPLIFICATION) {
                            break;
                        }
                        c.copied = after;
                        out.push(Out { slot, to: from, from: local, bytes: bytes.clone() });
                    }
                }
                (stable, out)
            }
        }
    }

    /// A probe of `len` bytes arrived from `from` on `slot` and `local`: what
    /// to send (the answer to a challenge under one of our sessions' keys, as
    /// long as the challenge, so it proves the way back carries that size
    /// too), and whether a peer announced a new relayed address (its relay
    /// path is to be made).
    #[allow(clippy::too_many_arguments)]
    fn probed(
        &mut self,
        slot: Slot,
        from: SocketAddr,
        local: Option<IpAddr>,
        len: usize,
        kind: u8,
        nonce: &[u8; NONCE_LEN],
        body: &[u8],
        mac: &[u8],
        now: Instant,
    ) -> (Vec<Out>, bool) {
        match kind {
            CHALLENGE => {
                let key = self
                    .peers
                    .iter()
                    .filter_map(|p| p.key)
                    .find(|k| super::ct_eq(&probe_mac(k, CHALLENGE, nonce), mac));
                let out = key.map(|key| Out { slot, to: from, from: local, bytes: probe(ANSWER, nonce, &key, len) });
                (out.into_iter().collect(), false)
            }
            ANSWER => {
                let i = self.validated(slot, from, nonce, mac, now);
                if let Some(i) = i.or_else(|| self.answered(slot, from, nonce, mac, now)) {
                    self.heard_on(i, slot);
                    self.rerouted(i, now);
                }
                (Vec::new(), false)
            }
            RELAYED => (Vec::new(), self.announced(nonce, body, mac)),
            CANDIDATES => (self.learn_direct(nonce, body, mac, now), false),
            DIRECT_STALLED => {
                let i = self.peers.iter().position(|p| {
                    p.key.is_some_and(|k| super::ct_eq(&probe_mac(&k, DIRECT_STALLED, nonce), mac))
                });
                (i.map(|i| self.evidence(i, Evidence::PeersDirectStalled, now)).unwrap_or_default(), false)
            }
            _ => (Vec::new(), false),
        }
    }

    /// An answer on a session's path (`slot`, `from`): its trust, and the
    /// peer it is of.
    fn answered(&mut self, slot: Slot, from: SocketAddr, nonce: &[u8; NONCE_LEN], mac: &[u8], now: Instant) -> Option<usize> {
        let i = self.peers.iter().position(|p| {
            p.key.is_some_and(|k| super::ct_eq(&probe_mac(&k, ANSWER, nonce), mac))
                && ((slot == PRIMARY && p.current == Some(from)) || p.relay_path() == Some((slot, from)))
        })?;
        let peer = &mut self.peers[i];
        let trust = if slot == PRIMARY { &mut peer.direct } else { &mut peer.relay.as_mut()?.trust };
        trust.answered(nonce, now).then_some(i)
    }

    /// A peer announced its direct addresses under its session's key: while
    /// the session has no trusted direct path each is challenged from our
    /// own socket, at the session's datagram size ([`proving_len`]); the one
    /// whose answer comes back becomes the direct path ([`Paths::validated`]).
    /// No new link and no handshake: the path is under the same connection.
    fn learn_direct(&mut self, nonce: &[u8; NONCE_LEN], body: &[u8], mac: &[u8], now: Instant) -> Vec<Out> {
        let Some(i) = self
            .peers
            .iter()
            .position(|p| p.key.is_some_and(|k| super::ct_eq(&probe_mac_with(&k, CANDIDATES, nonce, body), mac)))
        else {
            return Vec::new();
        };
        let addrs: Vec<SocketAddr> = body.get(1..).unwrap_or_default().chunks(ADDR_LEN).filter_map(addr_from).collect();
        let peer = &mut self.peers[i];
        peer.learned.retain(|(a, _)| addrs.contains(a));
        for a in addrs {
            if !peer.learned.iter().any(|(l, _)| *l == a) && peer.learned.len() < CANDIDATES_MAX {
                peer.learned.push((a, fresh_nonce()));
            }
        }
        self.challenge_learned(i, now)
    }

    /// Challenge each direct address peer `i` announced, from our own
    /// socket, while it has no trusted direct path.
    fn challenge_learned(&mut self, i: usize, now: Instant) -> Vec<Out> {
        let peer = &mut self.peers[i];
        let Some(key) = peer.key else { return Vec::new() };
        if peer.current.is_some() && peer.direct.path_trusted(now) {
            return Vec::new();
        }
        // Over the direct network path: never while it is congested.
        if !peer.direct.round_probes(now).announce {
            return Vec::new();
        }
        let len = proving_len(peer.size);
        // One nonce per address, asked again until it is answered: a late
        // answer to an earlier challenge still counts.
        peer.learned
            .iter()
            .map(|(to, nonce)| Out { slot: PRIMARY, to: *to, from: None, bytes: probe(CHALLENGE, nonce, &key, len) })
            .collect()
    }

    /// A peer announced its relayed address under its session's key: the
    /// address its relay path goes to. True when that is new (a view is to
    /// be made for it).
    fn announced(&mut self, nonce: &[u8; NONCE_LEN], body: &[u8], mac: &[u8]) -> bool {
        let Some(theirs) = addr_from(body) else { return false };
        let Some(peer) = self
            .peers
            .iter_mut()
            .find(|p| p.key.is_some_and(|k| super::ct_eq(&probe_mac_with(&k, RELAYED, nonce, body), mac)))
        else {
            return false;
        };
        match peer.relay.as_mut() {
            Some(r) if r.theirs == theirs => false,
            Some(r) => {
                crate::hooks::debug(&format!(
                    "tunlion: path: peer {} relayed at {theirs} (was {})",
                    peer.stable, r.theirs
                ));
                r.theirs = theirs;
                r.trust = Trust::default();
                true
            }
            None => {
                crate::hooks::debug(&format!("tunlion: path: peer {} relayed at {theirs}", peer.stable));
                peer.relay = Some(Relay::new(theirs, None));
                true
            }
        }
    }

    /// Record the route of peer `i` now, and when the path the session
    /// settles on changed ([`Peer::settled_on`]), tell its connection its
    /// path changed: THE one decision that the connection is on a new path
    /// (RFC 9000 9.4), for the relay once the direct path failed, the
    /// direct path again once it answers, and a validated new IP of the
    /// peer alike. Without it quinn kept the old path's congestion window,
    /// RTT and in-flight packets, so a sender whose window was full of what
    /// a silent path swallowed sent nothing until its backed-off probe
    /// timer fired. A suspect path is not a path change: it still carries,
    /// the session sends on both paths meanwhile, and the path keeps its
    /// congestion state.
    fn rerouted(&mut self, i: usize, now: Instant) {
        let peer = &mut self.peers[i];
        let route = peer.route_now(now);
        if route != peer.route {
            crate::hooks::debug(&format!(
                "tunlion: path: peer {} now on {route:?} (was {:?})",
                peer.stable, peer.route
            ));
            peer.route = route;
        }
        if let Some(settled) = peer.settled_on(route).filter(|s| *s != peer.settled) {
            peer.settled = settled;
            peer.changed.notify_one();
        }
    }

    /// What the connection's evidence about the path its data rides does
    /// to that path, for peer `i`: the record [`Trust::path_state`] decides
    /// from. The socket cannot read acknowledgements (they are encrypted);
    /// the connection can (quinn's `Connection::ack_overdue` and
    /// `ack_stalled`, RFC 9002 6.2).
    ///
    /// - Data overdue for 1 PTO: each path of the route is suspect, and is
    ///   challenged now, so the answer that ends the suspicion comes one
    ///   round trip later when the path still carries. A slow path gives
    ///   this sign too, so it costs the path nothing: the session sends on
    ///   both paths meanwhile.
    /// - Data stalled for 3 PTO: each path of the route fails now, not when
    ///   its trust window runs out. A direct path is one network path both
    ///   ways, so its failure is told to the peer over the relay path in a
    ///   probe MACed under the session key, and the peer's direct path fails
    ///   on it (`Evidence::PeersDirectStalled`): both ends move at once, not
    ///   the other one a trust window later. (A relay path is each end's own
    ///   allocation, a different path each way.)
    ///
    /// With both paths carrying there is nothing better to move to. An idle
    /// session has nothing in flight, so neither sign comes: its paths are
    /// judged by their challenges alone.
    fn evidence(&mut self, i: usize, evidence: Evidence, now: Instant) -> Vec<Out> {
        let peer = &mut self.peers[i];
        let route = peer.route_now(now);
        crate::hooks::debug(&format!("tunlion: path: peer {} {evidence:?} on {route:?}", peer.stable));
        let mut out = Vec::new();
        let size = peer.size;
        match (evidence, route) {
            (Evidence::Overdue, Route::Direct) => {
                if let (Some(key), Some(to)) = (peer.key, peer.current) {
                    peer.direct.suspected(now);
                    let (nonce, len) = peer.direct.challenge(now, size);
                    out.push(Out { slot: PRIMARY, to, from: None, bytes: probe(CHALLENGE, &nonce, &key, len) });
                }
            }
            (Evidence::Overdue, Route::Relay) => {
                if let (Some(key), Some((slot, to)), Some(r)) = (peer.key, peer.relay_path(), peer.relay.as_mut()) {
                    r.trust.suspected(now);
                    let (nonce, len) = r.trust.challenge(now, size);
                    out.push(Out { slot, to, from: None, bytes: probe(CHALLENGE, &nonce, &key, len) });
                }
            }
            (Evidence::Stalled, Route::Direct) => {
                peer.direct.failed(now);
                if let (Some(key), Some((slot, to))) = (peer.key, peer.relay_path()) {
                    out.push(Out { slot, to, from: None, bytes: probe(DIRECT_STALLED, &fresh_nonce(), &key, 0) });
                }
            }
            (Evidence::Stalled, Route::Relay) => {
                if let Some(r) = peer.relay.as_mut() {
                    r.trust.failed(now);
                }
            }
            (Evidence::PeersDirectStalled, _) => peer.direct.failed(now),
            (Evidence::Overdue | Evidence::Stalled, Route::Both) => {}
        }
        self.rerouted(i, now);
        out
    }

    /// The next moment a path of a session changes state by time alone: a
    /// trust lapses, or a challenge goes unanswered long enough to make its
    /// path suspect ([`Trust::path_state`]).
    fn next_lapse(&self, now: Instant) -> Option<Instant> {
        self.peers
            .iter()
            .filter(|p| p.key.is_some())
            .flat_map(|p| {
                let relay = p.relay.as_ref().filter(|r| r.view.is_some()).map(|r| &r.trust);
                [Some(&p.direct), relay].into_iter().flatten().flat_map(|t| [t.until, t.suspect_at()])
            })
            .flatten()
            .filter(|u| *u > now)
            .min()
    }

    /// One round of probing (every [`PROBE_EVERY`]): a challenge on each path
    /// of every session, our relayed address `ours` announced on each, and
    /// any route the lapse of a trust changed.
    fn round(&mut self, ours: Option<SocketAddr>, now: Instant) -> Vec<Out> {
        let mut out = Vec::new();
        for i in 0..self.peers.len() {
            let peer = &mut self.peers[i];
            let Some(key) = peer.key else { continue };
            let size = peer.size;
            let direct_probes = peer.direct.round_probes(now);
            if let Some(to) = peer.current.filter(|_| direct_probes.challenge) {
                let (nonce, len) = peer.direct.challenge(now, size);
                out.push(Out { slot: PRIMARY, to, from: None, bytes: probe(CHALLENGE, &nonce, &key, len) });
            }
            let relay_probes = peer.relay.as_ref().map(|r| r.trust.round_probes(now));
            if let (Some((slot, to)), Some(r)) = (peer.relay_path(), peer.relay.as_mut()) {
                if relay_probes.is_some_and(|p| p.challenge) {
                    let (nonce, len) = r.trust.challenge(now, size);
                    out.push(Out { slot, to, from: None, bytes: probe(CHALLENGE, &nonce, &key, len) });
                }
            }
            // Announces go only on a path that is not congested.
            let direct = peer.current.filter(|_| direct_probes.announce);
            let relay = peer.relay_path().filter(|_| relay_probes.is_some_and(|p| p.announce));
            let (direct_state, relay_state) = peer.path_states(now);
            let signal = announce_through_signaling(direct_state, relay_state);
            peer.owed.clear();
            if let Some(ours) = ours {
                let body = addr_bytes(ours);
                for (slot, to) in direct.map(|to| (PRIMARY, to)).into_iter().chain(relay) {
                    let bytes = probe_with(RELAYED, &fresh_nonce(), &body, &key);
                    out.push(Out { slot, to, from: None, bytes });
                }
                if signal {
                    peer.owed.push(probe_with(RELAYED, &fresh_nonce(), &body, &key));
                }
            }
            if !self.ours.is_empty() {
                let mut body = vec![self.ours.len().min(CANDIDATES_MAX) as u8];
                for a in self.ours.iter().take(CANDIDATES_MAX) {
                    body.extend_from_slice(&addr_bytes(*a));
                }
                for (slot, to) in direct.map(|to| (PRIMARY, to)).into_iter().chain(relay) {
                    let bytes = probe_with(CANDIDATES, &fresh_nonce(), &body, &key);
                    out.push(Out { slot, to, from: None, bytes });
                }
                if signal {
                    peer.owed.push(probe_with(CANDIDATES, &fresh_nonce(), &body, &key));
                }
            }
            out.extend(self.challenge_learned(i, now));
            self.rerouted(i, now);
        }
        out
    }

    /// THE decision that a candidate becomes a peer's path: an answer from
    /// the candidate itself, on the socket it was heard on, to its nonce,
    /// under the session's key. On our own socket it is the direct path; on
    /// a relay view, the address the relay path goes to.
    fn validated(
        &mut self,
        slot: Slot,
        from: SocketAddr,
        nonce: &[u8; NONCE_LEN],
        mac: &[u8],
        now: Instant,
    ) -> Option<usize> {
        let i = self.peers.iter().position(|p| {
            let heard = p.candidate.as_ref().is_some_and(|c| c.slot == slot && c.addr == from && c.nonce == *nonce);
            let learned = slot == PRIMARY && p.learned.iter().any(|(a, n)| *a == from && n == nonce);
            (heard || learned) && p.key.is_some_and(|k| super::ct_eq(&probe_mac(&k, ANSWER, nonce), mac))
        })?;
        let peer = &mut self.peers[i];
        crate::hooks::debug(&format!(
            "tunlion: path: peer {} validated at {from} on socket {slot} (was {:?})",
            peer.stable,
            peer.targets(peer.route)[0]
        ));
        peer.candidate = None;
        if slot == PRIMARY {
            peer.current = Some(from);
            peer.learned.clear();
            peer.direct = Trust::default();
            peer.direct.proven(now);
        } else {
            let relay = peer.relay.as_mut()?;
            relay.theirs = from;
            relay.trust = Trust::default();
            relay.trust.proven(now);
        }
        self.rerouted(i, now);
        Some(i)
    }

    /// Where quinn's datagram to `dest` goes: the paths of the session's
    /// route ([`best_path`]; the direct one is the peer's current, validated
    /// address), and a copy to its unvalidated candidate while the copies
    /// stay within the anti-amplification bound. A small single datagram is
    /// kept for a new address's first contact and for a switch of route.
    /// The route is recorded first ([`Paths::rerouted`]).
    fn send_to(&mut self, dest: SocketAddr, contents: &[u8], segment: usize, now: Instant) -> Sends {
        let len = contents.len();
        let single = segment >= len;
        let i = self.remember(dest);
        self.rerouted(i, now);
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
                (c.slot, c.addr, c.local)
            })
        });
        Sends { to: peer.targets(peer.route), copy }
    }
}

/// Where one of quinn's datagrams goes ([`Paths::send_to`]).
struct Sends {
    /// The route's paths ([`Peer::targets`]).
    to: [Option<(Slot, SocketAddr)>; 2],
    /// A copy to an unvalidated candidate: its socket, address and our
    /// local address it was heard on.
    copy: Option<(Slot, SocketAddr, Option<IpAddr>)>,
}

/// The socket under a direct link's quinn endpoint (see the module doc):
/// the path table over the socket that carries the datagrams.
pub(crate) struct PathSocket {
    /// The endpoint's own socket ([`PRIMARY`]).
    inner: Arc<dyn AsyncUdpSocket>,
    /// Every socket a path is on, by slot: the endpoint's own first, then
    /// a view of our relay allocation for each relay path.
    slots: RwLock<Vec<Option<Arc<dyn AsyncUdpSocket>>>>,
    paths: Mutex<Paths>,
    /// The address the socket had when it was made, its name in the registry.
    local: SocketAddr,
    /// The tag of the connection IDs its endpoint issues ([`TaggedCids`]).
    tag: u32,
    /// The allocation relay paths ride ([`PathSocket::warm_relay`]).
    relay: Mutex<Option<crate::relay::pool::RelayPool>>,
    /// The receive task's waker, for a slot added while it waits.
    recv_waker: Mutex<Option<Waker>>,
    /// The slot a receive looks at first, turn by turn.
    recv_turn: AtomicUsize,
    prober: AtomicBool,
    /// Each armed session's current datagram size, as its connection says
    /// it ([`proving_len`]), read outside the table's lock: quinn sends
    /// through this socket holding the connection's.
    sizes: Mutex<Vec<(SocketAddr, SessionSize)>>,
}

/// What reads a session's current datagram size from its connection.
pub(crate) type SessionSize = Arc<dyn Fn() -> u16 + Send + Sync>;

impl fmt::Debug for PathSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PathSocket({:?} over {:?})", self.local, self.inner)
    }
}


/// Send `transmit`'s datagrams on `sock` to `to`: one at a time to a socket
/// that takes one per send (a relay view) when quinn batched several.
fn send_on(sock: &dyn AsyncUdpSocket, transmit: &Transmit, to: SocketAddr, src_ip: Option<IpAddr>) -> io::Result<()> {
    let t = Transmit { destination: to, src_ip, ..*transmit };
    match transmit.segment_size {
        Some(size) if size < transmit.contents.len() && sock.max_transmit_segments() == 1 => {
            for seg in transmit.contents.chunks(size) {
                sock.try_send(&Transmit { contents: seg, segment_size: None, ..t })?;
            }
            Ok(())
        }
        _ => sock.try_send(&t),
    }
}

/// Probe every path of the socket's sessions, every [`PROBE_EVERY`], and
/// switch a session's route the moment a path's trust lapses, not at the
/// next round: a link heartbeat's verdict runs its own clock, and every
/// second of a silent path waited out is a second of it. Runs while the
/// socket lives.
async fn prober(me: Weak<PathSocket>) {
    let mut round = tokio::time::Instant::now();
    loop {
        let lapse = {
            let Some(me) = me.upgrade() else { return };
            let lapse = me.paths.lock().expect("paths").next_lapse(Instant::now());
            lapse
        };
        let wake = lapse.map_or(round, |l| round.min(tokio::time::Instant::from_std(l)));
        tokio::time::sleep_until(wake).await;
        let Some(me) = me.upgrade() else { return };
        let now = tokio::time::Instant::now();
        if now >= round {
            me.probe_round();
            round = (round + PROBE_EVERY).max(now);
        } else {
            me.reroute();
        }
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
        let me = Arc::new(Self {
            slots: RwLock::new(vec![Some(inner.clone())]),
            inner,
            paths: Mutex::default(),
            local,
            tag: next_tag(),
            relay: Mutex::default(),
            recv_waker: Mutex::default(),
            recv_turn: AtomicUsize::new(0),
            prober: AtomicBool::new(false),
            sizes: Mutex::default(),
        });
        let mut reg = registry().lock().expect("path sockets");
        reg.retain(|w| w.strong_count() > 0);
        reg.push(Arc::downgrade(&me));
        Ok(me)
    }

    /// The path table of an endpoint whose sessions are born over `view`, a
    /// view of our relay allocation: a relayed link's endpoint. Its own
    /// socket is a UDP socket, as every endpoint's, for the direct paths a
    /// session learns; the view is the relay path its sessions are born on.
    pub(crate) fn over_view(view: Arc<crate::relay::socket::RelayView>) -> io::Result<Arc<Self>> {
        let udp = super::handshake::udp_socket().map_err(io::Error::other)?;
        let me = Self::over(UdpSocket::learned_only(udp)?)?;
        view.serve(me.tag);
        let alloc = Arc::downgrade(view.allocation());
        let slot = {
            let mut slots = me.slots.write().expect("slots");
            slots.push(Some(view));
            slots.len() - 1
        };
        me.paths.lock().expect("paths").born = Some((slot, alloc));
        Ok(me)
    }

    /// Our direct addresses (the endpoint's own socket's port at each of our
    /// addresses), announced to every session's peer under its key.
    pub(crate) fn set_direct_candidates(&self, addrs: Vec<SocketAddr>) {
        self.paths.lock().expect("paths").ours = addrs;
    }

    /// The connection IDs of the endpoint over this socket.
    pub(crate) fn cids(&self) -> TaggedCids {
        TaggedCids { tag: self.tag }
    }

    fn knows(&self, stable: SocketAddr) -> bool {
        self.paths.lock().expect("paths").index_of(stable).is_some()
    }

    /// A session to the peer quinn knows at `stable` exported `key`: probes
    /// for that peer can be made and answered, and its paths are probed. Its
    /// direct path is trusted from now (the handshake ran on it).
    /// `size` reads the session's current datagram size, the length its
    /// probes prove a path for ([`proving_len`]).
    /// Returns what wakes at each switch of the session's route.
    pub(crate) fn arm(self: &Arc<Self>, stable: SocketAddr, key: [u8; 32], size: SessionSize) -> Arc<tokio::sync::Notify> {
        let now_size = size();
        {
            let mut sizes = self.sizes.lock().expect("sizes");
            sizes.retain(|(s, _)| *s != stable);
            sizes.push((stable, size));
        }
        let changed = {
            let mut paths = self.paths.lock().expect("paths");
            let i = paths.remember(stable);
            paths.peers[i].key = Some(key);
            paths.peers[i].size = now_size;
            // The handshake ran on the session's path: direct, or the
            // relay view it was born on.
            let now = Instant::now();
            let peer = &mut paths.peers[i];
            match (peer.current, peer.relay.as_mut()) {
                (None, Some(relay)) => relay.trust.proven(now),
                _ => peer.direct.proven(now),
            }
            paths.peers[i].changed.clone()
        };
        if !self.prober.swap(true, Ordering::Relaxed) {
            tokio::spawn(prober(Arc::downgrade(self)));
        }
        changed
    }

    /// The connection of the session with the peer quinn knows at `stable`
    /// gave `evidence` about the path its data rides ([`Paths::evidence`]).
    pub(crate) fn evidence_of(&self, stable: SocketAddr, evidence: Evidence) {
        let outs = {
            let mut paths = self.paths.lock().expect("paths");
            match paths.index_of(stable) {
                Some(i) => paths.evidence(i, evidence, Instant::now()),
                None => Vec::new(),
            }
        };
        for out in outs {
            self.send_probe(out);
        }
    }

    /// That session ended: its key no longer answers, its relay path goes.
    pub(crate) fn disarm(&self, stable: SocketAddr, key: [u8; 32]) {
        let mut paths = self.paths.lock().expect("paths");
        if let Some(i) = paths.index_of(stable) {
            if paths.peers[i].key == Some(key) {
                self.sizes.lock().expect("sizes").retain(|(s, _)| *s != stable);
                let peer = &mut paths.peers[i];
                peer.key = None;
                peer.candidate = None;
                peer.direct = Trust::default();
                if let Some(relay) = peer.relay.take() {
                    let mut slots = self.slots.write().expect("slots");
                    for slot in relay.view.map(|(slot, _, _)| slot).into_iter().chain(relay.leaving) {
                        slots[slot] = None;
                        if paths.born.as_ref().is_some_and(|(b, _)| *b == slot) {
                            paths.born = None;
                        }
                    }
                }
            }
        }
    }

    /// Keep a relay path warm under every session of this socket, over the
    /// allocation `pool` holds now (design 6.3: one refreshed allocation, a
    /// new one added as a path and the old one removed).
    pub(crate) fn warm_relay(&self, pool: crate::relay::pool::RelayPool) {
        *self.relay.lock().expect("relay") = Some(pool);
        self.probe_round();
    }

    /// The path announces the session with the peer quinn knows at
    /// `stable` owes to signaling ([`announce_through_signaling`]), taken:
    /// each round's are new, so a later call gets the next round's.
    pub(crate) fn signal_announces(&self, stable: SocketAddr) -> Vec<Vec<u8>> {
        let mut paths = self.paths.lock().expect("paths");
        paths.index_of(stable).map(|i| std::mem::take(&mut paths.peers[i].owed)).unwrap_or_default()
    }

    /// A path announce the peer sent through signaling: taken as an in-band
    /// one is (its MAC under a session key of this socket, a relayed
    /// address made the relay path's candidate, direct addresses learned),
    /// and challenged by the session's next probe round, never answered at
    /// once: while neither end has a carrying path, a round in answer owes
    /// the peer an announce of ours, which it would answer the same way,
    /// and the two ends would announce to each other, and probe their
    /// starved paths, as fast as signaling carries it. Anything else
    /// (another kind of probe, a MAC under no key here) is ignored.
    pub(crate) fn signaled_announce(&self, bytes: &[u8]) {
        let Some((kind, nonce, body, mac)) = parse_probe_with(bytes) else { return };
        let relayed = {
            let mut paths = self.paths.lock().expect("paths");
            match kind {
                RELAYED => paths.announced(&nonce, body, mac),
                CANDIDATES => {
                    let _ = paths.learn_direct(&nonce, body, mac, Instant::now());
                    false
                }
                _ => false,
            }
        };
        if relayed {
            self.reconcile_relays(self.our_relay().as_ref());
        }
    }

    /// Our allocation now, if a relay is kept warm and one is ready.
    fn our_relay(&self) -> Option<Arc<crate::relay::socket::RelaySocket>> {
        self.relay.lock().expect("relay").as_ref().and_then(|p| p.current()).map(|p| p.socket)
    }

    /// Give each session whose peer announced a relayed address (or that
    /// was born over the relay) a view of our allocation to it: made when
    /// there is none, made anew when the peer's address or our allocation
    /// changed (a rotation: the new allocation added as the path, the old
    /// one's view removed, so the old allocation is let go of), dropped when
    /// we have no allocation. Nothing changes on a socket no relay is kept
    /// warm for.
    fn reconcile_relays(&self, ours: Option<&Arc<crate::relay::socket::RelaySocket>>) {
        if self.relay.lock().expect("relay").is_none() {
            return;
        }
        let mut added = false;
        {
            let mut paths = self.paths.lock().expect("paths");
            let mut slots = self.slots.write().expect("slots");
            let mut dropped = Vec::new();
            for peer in paths.peers.iter_mut().filter(|p| p.key.is_some()) {
                let Some(relay) = peer.relay.as_mut() else { continue };
                // The peer sends to our allocation now: the earlier ones go.
                if relay.heard && !relay.leaving.is_empty() {
                    if let Some(ours) = ours {
                        crate::hooks::debug(&format!(
                            "tunlion: path: peer {} heard on our relay allocation {}; the earlier one is let go",
                            peer.stable,
                            ours.relayed()
                        ));
                    }
                    for slot in relay.leaving.drain(..) {
                        slots[slot] = None;
                        dropped.push(slot);
                    }
                }
                let current = match (&relay.view, ours) {
                    (Some((_, theirs, alloc)), Some(ours)) => {
                        std::ptr::eq(alloc.as_ptr(), Arc::as_ptr(ours)) && *theirs == relay.theirs
                    }
                    (None, None) => true,
                    _ => false,
                };
                if current {
                    continue;
                }
                if let Some((slot, _, alloc)) = relay.view.take() {
                    // Make before break on the receiving side too: a view of
                    // an allocation of ours that is still there keeps
                    // receiving until the peer is heard on the new one. One
                    // on the allocation we keep (the peer's address moved)
                    // or on a lost one has nothing more to receive.
                    let earlier = alloc.upgrade().filter(|a| {
                        !a.lost() && ours.is_none_or(|o| !std::ptr::eq(Arc::as_ptr(a), Arc::as_ptr(o)))
                    });
                    if earlier.is_some() && ours.is_some() {
                        relay.leaving.push(slot);
                        if relay.leaving.len() > LEAVING_MAX {
                            let oldest = relay.leaving.remove(0);
                            slots[oldest] = None;
                            dropped.push(oldest);
                        }
                    } else {
                        slots[slot] = None;
                        dropped.push(slot);
                    }
                }
                relay.heard = false;
                relay.trust = Trust::default();
                if let Some(ours) = ours {
                    let view = ours.view(Some(relay.theirs));
                    view.serve(self.tag);
                    let slot = match slots.iter().position(Option::is_none) {
                        Some(free) => free,
                        None => {
                            slots.push(None);
                            slots.len() - 1
                        }
                    };
                    slots[slot] = Some(view);
                    relay.view = Some((slot, relay.theirs, Arc::downgrade(ours)));
                    added = true;
                }
            }
            if paths.born.as_ref().is_some_and(|(b, _)| dropped.contains(b)) {
                paths.born = None;
            }
        }
        if added {
            if let Some(w) = self.recv_waker.lock().expect("recv waker").as_ref() {
                w.wake_by_ref();
            }
        }
    }

    /// Switch every session whose route a lapse of trust changed.
    fn reroute(&self) {
        let now = Instant::now();
        let mut paths = self.paths.lock().expect("paths");
        for i in 0..paths.peers.len() {
            paths.rerouted(i, now);
        }
    }

    /// One round of probing ([`Paths::round`]), at each session's current
    /// datagram size.
    fn probe_round(&self) {
        let ours = self.our_relay();
        self.reconcile_relays(ours.as_ref());
        let readers: Vec<(SocketAddr, SessionSize)> = self.sizes.lock().expect("sizes").clone();
        let sizes: Vec<(SocketAddr, u16)> = readers.into_iter().map(|(stable, size)| (stable, size())).collect();
        let mut paths = self.paths.lock().expect("paths");
        for (stable, size) in sizes {
            if let Some(i) = paths.index_of(stable) {
                paths.peers[i].size = size;
            }
        }
        let outs = paths.round(ours.map(|s| s.relayed()), Instant::now());
        drop(paths);
        for out in outs {
            self.send_probe(out);
        }
    }

    /// The route the peer quinn knows at `stable` is sent on.
    #[cfg(test)]
    pub(crate) fn route(&self, stable: SocketAddr) -> Route {
        let paths = self.paths.lock().expect("paths");
        paths.index_of(stable).map_or(Route::Direct, |i| paths.peers[i].route)
    }

    /// Whether the peer's relay path is validated and answering.
    #[cfg(test)]
    pub(crate) fn relay_trusted(&self, stable: SocketAddr) -> bool {
        let paths = self.paths.lock().expect("paths");
        paths.index_of(stable).is_some_and(|i| {
            paths.peers[i].relay.as_ref().is_some_and(|r| r.view.is_some() && r.trust.path_trusted(Instant::now()))
        })
    }

    /// The address datagrams to the peer quinn knows at `stable` go to: its
    /// direct path, else its relay path.
    pub(crate) fn current(&self, stable: SocketAddr) -> SocketAddr {
        let paths = self.paths.lock().expect("paths");
        paths
            .index_of(stable)
            .and_then(|i| paths.peers[i].targets(paths.peers[i].route)[0].map(|(_, to)| to))
            .unwrap_or(stable)
    }

    /// The allocation of ours the session with the peer quinn knows at
    /// `stable` rides now: its relay path's (`Transport::relay_allocation`).
    pub(crate) fn riding(&self, stable: SocketAddr) -> Option<Arc<crate::relay::socket::RelaySocket>> {
        let paths = self.paths.lock().expect("paths");
        let i = paths.index_of(stable)?;
        paths.peers[i].relay.as_ref()?.view.as_ref()?.2.upgrade()
    }

    fn send_probe(&self, out: Out) {
        let Some(sock) = self.slot(out.slot) else { return };
        let t = Transmit { destination: out.to, ecn: None, contents: &out.bytes, segment_size: None, src_ip: out.from };
        let _ = sock.try_send(&t);
    }

    fn slot(&self, slot: Slot) -> Option<Arc<dyn AsyncUdpSocket>> {
        self.slots.read().expect("slots").get(slot).cloned().flatten()
    }
}

impl PathSocket {
    /// Receive from any slot, each in turn first, so a busy direct socket
    /// never starves the relay's: the slot and the datagram count.
    fn poll_slots(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<(Slot, usize)>> {
        {
            // Before the slots are read: a slot added after it is woken for.
            let mut w = self.recv_waker.lock().expect("recv waker");
            if !w.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *w = Some(cx.waker().clone());
            }
        }
        let slots = self.slots.read().expect("slots");
        if slots.len() == 1 {
            return self.inner.poll_recv(cx, bufs, meta).map_ok(|n| (PRIMARY, n));
        }
        let first = self.recv_turn.fetch_add(1, Ordering::Relaxed);
        for k in 0..slots.len() {
            let slot = (first + k) % slots.len();
            if let Some(sock) = &slots[slot] {
                if let Poll::Ready(r) = sock.poll_recv(cx, bufs, meta) {
                    return Poll::Ready(r.map(|n| (slot, n)));
                }
            }
        }
        Poll::Pending
    }
}

impl AsyncUdpSocket for PathSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    /// quinn's datagram to the session's route. Only the direct socket's
    /// error is quinn's: its poller is the direct socket's, so a relay view
    /// that cannot take a datagram now loses it, as UDP would.
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let sends = self.paths.lock().expect("paths").send_to(
            transmit.destination,
            transmit.contents,
            transmit.segment_size.unwrap_or(transmit.contents.len()),
            Instant::now(),
        );
        for (slot, to) in sends.to.into_iter().flatten() {
            if slot == PRIMARY {
                self.inner.try_send(&Transmit { destination: to, ..*transmit })?;
            } else if let Some(sock) = self.slot(slot) {
                let _ = send_on(sock.as_ref(), transmit, to, None);
            }
        }
        match sends.copy {
            Some((PRIMARY, addr, local)) => {
                let _ = self.inner.try_send(&Transmit { destination: addr, src_ip: local, ..*transmit });
            }
            Some((slot, addr, _)) => {
                if let Some(sock) = self.slot(slot) {
                    let _ = send_on(sock.as_ref(), transmit, addr, None);
                }
            }
            None => {}
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (slot, n) = ready!(self.poll_slots(cx, bufs, meta))?;
        let now = Instant::now();
        let mut outs = Vec::new();
        let mut announced = false;
        {
            let mut paths = self.paths.lock().expect("paths");
            for (buf, m) in bufs.iter().zip(meta.iter_mut()).take(n) {
                let data = &buf[..m.len];
                let stride = m.stride.max(1);
                let mut quic = None;
                for seg in data.chunks(stride) {
                    match parse_probe_with(seg) {
                        Some((kind, nonce, body, mac)) => {
                            let (out, new) = paths.probed(slot, m.addr, m.dst_ip, seg.len(), kind, &nonce, body, mac, now);
                            outs.extend(out);
                            announced |= new;
                        }
                        None if quic.is_none() => quic = Some(seg),
                        None => {}
                    }
                }
                if let Some(seg) = quic {
                    let (seen_from, out) = paths.arrived(slot, m.addr, m.dst_ip, seg, m.len, now);
                    m.addr = seen_from;
                    outs.extend(out);
                }
            }
        }
        if announced {
            self.reconcile_relays(self.our_relay().as_ref());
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
    /// The socket of a relayed link's endpoint, which carries only the
    /// direct paths its sessions learn ([`PathSocket::over_view`]): the
    /// direct path the gates' test block (`TUNLION_DIRECT_TEST_BLOCK`)
    /// covers, as it covers the race's direct candidates.
    learned_only: bool,
    /// The census token (`live::SocketToken`): held for exactly the
    /// socket's life, as `direct::counted_endpoint` holds it for an endpoint
    /// off the path socket.
    _token: crate::live::SocketToken,
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UdpSocket({:?})", self.io.local_addr().ok())
    }
}

impl UdpSocket {
    pub(crate) fn new(sock: std::net::UdpSocket) -> io::Result<Arc<Self>> {
        let state = UdpSocketState::new((&sock).into())?;
        let token = crate::live::SocketToken::new(sock.local_addr()?.port());
        let io = tokio::net::UdpSocket::from_std(sock)?;
        Ok(Arc::new(Self { io, state, gone: Mutex::default(), learned_only: false, _token: token }))
    }

    /// The socket of a relayed link's endpoint ([`PathSocket::over_view`]).
    fn learned_only(sock: std::net::UdpSocket) -> io::Result<Arc<Self>> {
        let mut me = Self::new(sock)?;
        Arc::get_mut(&mut me).expect("just made").learned_only = true;
        Ok(me)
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

/// Direct-flap gate hook (test-only): `TUNLION_TEST_DIRECT_PATH_FLAP_MS=N`
/// makes every direct path of this process carry for N ms, then swallow
/// everything sent on it for N ms, and so on (a carrier NAT that keeps
/// losing the path), until `TUNLION_TEST_DIRECT_DIE_UNTIL_MS=M` ms of uptime,
/// when the network heals. A path event under the session: the connection
/// is never closed by it. Each change is logged once, for the gate.
#[cfg(feature = "test-hooks")]
fn test_direct_path_down() -> bool {
    use std::sync::atomic::{AtomicU8, Ordering};
    static CONF: std::sync::OnceLock<Option<(u64, Option<u64>, std::time::Instant)>> = std::sync::OnceLock::new();
    static LAST: AtomicU8 = AtomicU8::new(2);
    let Some((flap, until, start)) = *CONF.get_or_init(|| {
        let flap = std::env::var("TUNLION_TEST_DIRECT_PATH_FLAP_MS").ok()?.parse::<u64>().ok().filter(|n| *n > 0)?;
        let until = std::env::var("TUNLION_TEST_DIRECT_DIE_UNTIL_MS").ok().and_then(|v| v.parse::<u64>().ok());
        Some((flap, until, std::time::Instant::now()))
    }) else {
        return false;
    };
    let t = start.elapsed().as_millis() as u64;
    let down = until.is_none_or(|u| t < u) && (t / flap) % 2 == 1;
    if LAST.swap(down as u8, Ordering::Relaxed) != down as u8 {
        eprintln!(
            "[test] direct path {} at {t} ms (TUNLION_TEST_DIRECT_PATH_FLAP_MS)",
            if down { "down" } else { "up" }
        );
    }
    down
}

impl AsyncUdpSocket for UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    /// As quinn-udp sends: a datagram the network refuses is a lost one,
    /// except one from a pinned source the host no longer has, which the
    /// routed source carries instead.
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        #[cfg(feature = "test-hooks")]
        if test_direct_path_down() {
            // The path-flap hook: the direct path swallows what is sent.
            return Ok(());
        }
        if self.learned_only && super::test_block() {
            // The gates' direct block: while it holds, a relayed session's
            // direct path is a black hole, as the race's direct candidates
            // are, so the session stays on the relay until it lifts.
            return Ok(());
        }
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
