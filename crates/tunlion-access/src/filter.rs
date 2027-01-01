//! The stateful per-peer inbound filter (design section 3, rule 6; CONTRACT A8).
//!
//! For a packet arriving from peer P:
//!   - the return of a flow we opened through P passes (connection tracking),
//!     and so does an ICMP/ICMPv6 error whose embedded header is such a flow;
//!   - any other source that is not P's overlay address (v4 or v6) is dropped;
//!   - a packet to one of our own interface addresses gets the engine's
//!     decision for its port;
//!   - a packet to another overlay address is dropped;
//!   - anything else needs P's route grant on us (the engine never routes to
//!     our own addresses, the overlay, loopback, link-local, multicast or
//!     broadcast).
//!
//! Connection tracking is consulted FIRST, for every source. The reference
//! model consults it only for foreign sources; without the change, the reply
//! to a connection we opened to P's own listener would be judged as a new
//! connection to our ephemeral port and dropped on an explicit-only device.
//! No vector case is affected (its tracked flow has a foreign source).

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;

use crate::net::Prefix;
use crate::packet::{Body, Flow, Packet};

/// Why a packet was dropped. Counted per peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Drop {
    /// Not well-formed IPv4/IPv6.
    Malformed,
    /// A source that is neither the peer's overlay address nor a flow of ours.
    Source,
    /// An ICMP error that embeds no flow we opened through this peer.
    Unrelated,
    /// Our own address, on a port the engine does not allow this peer.
    Port,
    /// Another overlay address: we never carry peer-to-peer overlay traffic.
    Overlay,
    /// Elsewhere, and the peer holds no route grant on us covering it.
    Route,
}

impl Drop {
    pub const ALL: [Drop; 6] = [Drop::Malformed, Drop::Source, Drop::Unrelated, Drop::Port, Drop::Overlay, Drop::Route];

    pub fn as_str(self) -> &'static str {
        match self {
            Drop::Malformed => "malformed",
            Drop::Source => "source",
            Drop::Unrelated => "unrelated-icmp",
            Drop::Port => "port",
            Drop::Overlay => "overlay",
            Drop::Route => "route",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

/// Idle lifetime of a tracked flow, in the caller's seconds.
pub const TCP_IDLE: u64 = 3600;
pub const OTHER_IDLE: u64 = 180;
/// At most this many flows; the oldest is evicted beyond it.
pub const MAX_FLOWS: usize = 65536;

/// Flows we opened, per peer. `now` is any monotonic count of seconds.
#[derive(Debug)]
pub struct Conntrack<P> {
    flows: HashMap<(P, Flow), u64>,
}

impl<P: Eq + Hash + Clone> Default for Conntrack<P> {
    fn default() -> Self {
        Conntrack { flows: HashMap::new() }
    }
}

impl<P: Eq + Hash + Clone> Conntrack<P> {
    fn idle(f: &Flow) -> u64 {
        if f.proto == crate::packet::TCP {
            TCP_IDLE
        } else {
            OTHER_IDLE
        }
    }

    /// Record a packet we are sending through `peer`.
    pub fn outbound(&mut self, peer: &P, pkt: &Packet, now: u64) {
        let Some(f) = pkt.outbound_flow() else { return };
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&(peer.clone(), f)) {
            self.flows.retain(|(_, f), t| now.saturating_sub(*t) <= Self::idle(f));
            if self.flows.len() >= MAX_FLOWS {
                if let Some(oldest) = self.flows.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) {
                    self.flows.remove(&oldest);
                }
            }
        }
        self.flows.insert((peer.clone(), f), now);
    }

    /// Stop tracking a flow (its return no longer passes as ours).
    pub fn forget(&mut self, peer: &P, f: &Flow) {
        self.flows.remove(&(peer.clone(), *f));
    }

    pub fn tracked(&self, peer: &P, f: &Flow, now: u64) -> bool {
        self.flows.get(&(peer.clone(), *f)).is_some_and(|t| now.saturating_sub(*t) <= Self::idle(f))
    }

    /// Any live flow with this peer between `remote` and `local` (for a
    /// non-first fragment, which carries no ports).
    fn tracked_pair(&self, peer: &P, remote: IpAddr, local: IpAddr, now: u64) -> bool {
        self.flows.iter().any(|((p, f), t)| {
            p == peer && f.remote == remote && f.local == local && now.saturating_sub(*t) <= Self::idle(f)
        })
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

/// Our side of the filter: every interface address (enumerated live, both
/// families), the overlay ranges, the ports our overlay address relays to
/// a local target (`expose`), and the TCP ports the daemon serves itself on
/// the overlay address (the built-in ssh server's 22).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Own {
    pub addrs: Vec<IpAddr>,
    pub overlays: Vec<Prefix>,
    pub relayed: Vec<u16>,
    pub served: Vec<u16>,
}

impl Own {
    /// Is `dst:dport` over TCP a port the daemon itself serves on its overlay
    /// address? Such a server makes the decision itself, per login, and says
    /// it to the client in words; the filter only lets the peer's own traffic
    /// reach it, so a refusal is never a silent drop. Pure.
    pub fn daemon_served(&self, dst: IpAddr, proto: u8, dport: u16) -> bool {
        proto == crate::packet::TCP
            && self.served.contains(&dport)
            && self.overlays.iter().any(|p| p.contains(dst))
    }

    /// [`Own::daemon_served`] for a whole packet to one of our addresses.
    pub fn serves_packet(&self, pkt: &Packet) -> bool {
        match pkt.body {
            Body::Ports { proto, dport, .. } => self.addrs.contains(&pkt.dst) && self.daemon_served(pkt.dst, proto, dport),
            _ => false,
        }
    }

    /// Does a connection to `dst:port`, one of our addresses, reach a listener
    /// on localhost? It does for our loopback, and for a port our overlay
    /// address relays there. Rule 6 keeps both out of LAN-like reach.
    pub fn localhost(&self, dst: IpAddr, port: u16) -> bool {
        crate::engine::is_loopback(dst)
            || (self.relayed.contains(&port) && self.overlays.iter().any(|p| p.contains(dst)))
    }
}

/// Decide one packet from `peer`, whose overlay addresses are `peer_addrs`.
/// `port_ok` and `route_ok` are the engine's answers for this peer;
/// `port_ok` also gets whether the port is on localhost ([`Own::localhost`]),
/// a different question (rule 6 excludes localhost).
#[allow(clippy::too_many_arguments)]
pub fn check<P: Eq + Hash + Clone>(
    peer: &P,
    peer_addrs: &[IpAddr],
    pkt: &Packet,
    ct: &Conntrack<P>,
    own: &Own,
    now: u64,
    port_ok: impl FnOnce(u16, bool) -> bool,
    route_ok: impl FnOnce(IpAddr) -> bool,
) -> Result<(), Drop> {
    let from_peer = peer_addrs.contains(&pkt.src);
    if let Some(f) = pkt.inbound_flow() {
        if ct.tracked(peer, &f, now) {
            return Ok(());
        }
    }
    match pkt.body {
        Body::Error { embedded } => {
            // related: the error must carry the header of a flow we opened via P
            return if ct.tracked(peer, &embedded, now) { Ok(()) } else { Err(Drop::Unrelated) };
        }
        Body::Fragment if !from_peer => {
            return if ct.tracked_pair(peer, pkt.src, pkt.dst, now) { Ok(()) } else { Err(Drop::Source) };
        }
        _ => {}
    }
    if !from_peer {
        return Err(Drop::Source);
    }
    if own.addrs.contains(&pkt.dst) {
        return match pkt.body {
            // The daemon's own server on the overlay address (the ssh server):
            // it asks the engine itself for every login and refuses in words.
            Body::Ports { proto, dport, .. } if own.daemon_served(pkt.dst, proto, dport) => Ok(()),
            Body::Ports { dport, .. } if port_ok(dport, own.localhost(pkt.dst, dport)) => Ok(()),
            // A ping tells a peer no more than its live link already does.
            Body::Echo { request: true, .. } => Ok(()),
            // A later fragment's first fragment was decided on its port.
            Body::Fragment => Ok(()),
            _ => Err(Drop::Port),
        };
    }
    if own.overlays.iter().any(|p| p.contains(pkt.dst)) {
        return Err(Drop::Overlay);
    }
    if route_ok(pkt.dst) {
        Ok(())
    } else {
        Err(Drop::Route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{build, parse};

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn own() -> Own {
        Own {
            addrs: vec![a("198.18.0.2"), a("192.168.1.9"), a("127.0.0.1")],
            overlays: vec!["198.18.0.0/15".parse().unwrap()],
            relayed: vec![8080],
            served: Vec::new(),
        }
    }

    #[test]
    fn a_port_the_daemon_serves_on_the_overlay_reaches_its_server_without_the_port_decision() {
        let mut own = own();
        own.served = vec![22];
        let peer = "pop";
        let from = [a("198.18.0.7")];
        let deny = |_, _| false;
        let pkt = |src: &str, dst: &str, port| parse(&build::tcp(a(src), 40000, a(dst), port)).unwrap();
        // the overlay address, TCP 22: the server decides, not the filter
        assert_eq!(check(&peer, &from, &pkt("198.18.0.7", "198.18.0.2", 22), &Conntrack::default(), &own, 1, deny, |_| false), Ok(()));
        // only from the peer's own overlay address
        assert_eq!(check(&peer, &from, &pkt("198.18.0.9", "198.18.0.2", 22), &Conntrack::default(), &own, 1, deny, |_| false), Err(Drop::Source));
        // not on the LAN address: there port 22 is the host's own, decided as before
        assert_eq!(check(&peer, &from, &pkt("198.18.0.7", "192.168.1.9", 22), &Conntrack::default(), &own, 1, deny, |_| false), Err(Drop::Port));
        // not another port
        assert_eq!(check(&peer, &from, &pkt("198.18.0.7", "198.18.0.2", 23), &Conntrack::default(), &own, 1, deny, |_| false), Err(Drop::Port));
        // not UDP
        let udp = parse(&build::udp(a("198.18.0.7"), 40000, a("198.18.0.2"), 22, b"x")).unwrap();
        assert_eq!(check(&peer, &from, &udp, &Conntrack::default(), &own, 1, deny, |_| false), Err(Drop::Port));
        // and nothing when the daemon serves nothing there
        own.served.clear();
        assert_eq!(check(&peer, &from, &pkt("198.18.0.7", "198.18.0.2", 22), &Conntrack::default(), &own, 1, deny, |_| false), Err(Drop::Port));
    }

    #[test]
    fn a_port_the_overlay_relays_to_localhost_is_a_localhost_port() {
        let own = own();
        let ask = |dst: &str, port| {
            let p = parse(&build::tcp(a("198.18.0.7"), 40000, a(dst), port)).unwrap();
            let mut seen = None;
            let _ = check(&"pop", &[a("198.18.0.7")], &p, &Conntrack::default(), &own, 1, |_, l| {
                seen = Some(l);
                true
            }, |_| false);
            seen
        };
        assert_eq!(ask("198.18.0.2", 8080), Some(true), "the overlay address relays 8080");
        assert_eq!(ask("198.18.0.2", 8081), Some(false), "8081 is not relayed");
        assert_eq!(ask("192.168.1.9", 8080), Some(false), "only the overlay address relays");
        assert_eq!(ask("127.0.0.1", 9), Some(true), "loopback is always localhost");
    }

    #[test]
    fn the_reply_to_our_own_connection_to_a_peer_passes_on_an_explicit_only_device() {
        let mut ct = Conntrack::default();
        let peer = "pop";
        let out = parse(&build::tcp(a("198.18.0.2"), 51000, a("198.18.0.7"), 22)).unwrap();
        ct.outbound(&peer, &out, 10);
        let reply = parse(&build::tcp(a("198.18.0.7"), 22, a("198.18.0.2"), 51000)).unwrap();
        let deny = |_, _| false;
        assert_eq!(check(&peer, &[a("198.18.0.7")], &reply, &ct, &own(), 11, deny, |_| false), Ok(()));
        // a new connection from the peer to the same port is still judged
        let fresh = parse(&build::tcp(a("198.18.0.7"), 22, a("198.18.0.2"), 51001)).unwrap();
        assert_eq!(check(&peer, &[a("198.18.0.7")], &fresh, &ct, &own(), 11, deny, |_| false), Err(Drop::Port));
        // tracked flows expire
        assert_eq!(check(&peer, &[a("198.18.0.7")], &reply, &ct, &own(), 11 + TCP_IDLE + 1, deny, |_| false), Err(Drop::Port));
    }

    #[test]
    fn a_flow_is_tracked_per_peer() {
        let mut ct = Conntrack::default();
        let out = parse(&build::udp(a("198.18.0.2"), 5000, a("8.8.8.8"), 53, b"q")).unwrap();
        ct.outbound(&"exit", &out, 0);
        let back = parse(&build::udp(a("8.8.8.8"), 53, a("198.18.0.2"), 5000, b"r")).unwrap();
        assert_eq!(check(&"exit", &[a("198.18.0.9")], &back, &ct, &own(), 1, |_, _| true, |_| true), Ok(()));
        assert_eq!(check(&"other", &[a("198.18.0.8")], &back, &ct, &own(), 1, |_, _| true, |_| true), Err(Drop::Source));
    }

    #[test]
    fn conntrack_is_bounded() {
        let mut ct = Conntrack::default();
        for i in 0..(MAX_FLOWS as u32 + 10) {
            let ip = IpAddr::V4((0x0a00_0000u32 + i).into());
            let out = parse(&build::udp(a("198.18.0.2"), 5000, ip, 53, b"q")).unwrap();
            ct.outbound(&"p", &out, 5);
        }
        assert_eq!(ct.len(), MAX_FLOWS);
        // expired flows go first
        let out = parse(&build::udp(a("198.18.0.2"), 5000, a("9.9.9.9"), 53, b"q")).unwrap();
        ct.outbound(&"p", &out, 5 + OTHER_IDLE + 1);
        assert_eq!(ct.len(), 1);
    }
}
