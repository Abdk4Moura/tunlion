//! Local discovery in the command and daemon loops: the seam between
//! `filament_transport::lan` (sockets, listener, store) and `Conn`.
//!
//! A LAN link is a direct-QUIC link that met without the server. It goes
//! through the same `Ev::DirectReady` handling as a signaled direct link, so
//! trust, identity, capability gates and the warm path are the existing ones.
//! The only extra state is a seeded pending entry (which secret proved the
//! link) and a roster entry naming it.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use filament_transport::clock::Instant;
use std::time::Duration;

use filament_transport::lan::{self, LanEvent, LanKey};
use filament_transport::net::{AttemptId, Ev};
use serde_json::json;
use tokio::sync::mpsc::UnboundedSender;
use tunlion_lan::record::{not_circular, RouteOwner};

use crate::conn::{Conn, DirectAuth, DirectPending};

/// Route ownership for the circular-route guard (spec section 9.3): an
/// address belongs to the link to X when it is X's overlay address, as the
/// device store recorded it or as the live overlay table has it. Built from
/// state, never from an interface name.
#[derive(Default)]
pub struct Ownership(pub HashMap<IpAddr, String>);

impl RouteOwner for Ownership {
    fn carried_by(&self, ip: IpAddr) -> Option<String> {
        self.0.get(&ip.to_canonical()).cloned()
    }
}

impl Ownership {
    /// From the device store's recorded overlay addresses and the overlay's
    /// live peers (petname, address).
    pub fn build(stored: impl IntoIterator<Item = (String, Option<String>, Option<String>)>, live: impl IntoIterator<Item = (String, IpAddr)>) -> Ownership {
        let mut m = HashMap::new();
        for (name, v6, v4) in stored {
            for a in [v6, v4].into_iter().flatten() {
                if let Ok(ip) = a.parse::<IpAddr>() {
                    m.insert(ip, name.clone());
                }
            }
        }
        for (name, ip) in live {
            m.insert(ip, name);
        }
        Ownership(m)
    }
}

impl Conn {
    /// Record that `pid` is a LAN link authenticated with `secret` for `name`.
    /// The reservation carries the exact attempt and device binding. It mints
    /// no worker key; adoption makes a live device binding the pair.
    ///
    /// A fleet link is filed under no device name, whichever end dialed: the
    /// fleet secret proves membership, not which member answered, so the
    /// name it was dialed for (`name`) is kept only in its reservation, where
    /// it stands for the device until the link's hello names who answered
    /// (`LanBinding::standing_for`). The answering end files it the same way.
    pub fn seed_lan(&mut self, pid: &str, name: &str, secret: &str, fleet: bool, attempt: AttemptId) {
        let filed = if fleet { crate::limits::FLEET_LINK_NAME } else { name };
        self.roster.insert(pid.to_string(), json!({ "id": pid, "name": filed, "via": lan::ROUTE_LAN }));
        self.next_gen += 1;
        let auth = if fleet {
            DirectAuth::lan_fleet(self.next_gen)
        } else {
            DirectAuth::lan_device(self.next_gen, name, secret)
        };
        self.direct_pending.insert(
            pid.to_string(),
            DirectPending {
                offer_nonce: String::new(),
                attempt,
                auth,
                race_task: None,
                secret: (name.to_string(), secret.to_string()),
                fleet,
                lan: true,
                ephemeral: false,
                deadline: Instant::now() + Duration::from_secs(30),
                racing: true,
                endpoint: None,
                punch_sock: None,
                peer_relay: Default::default(),
                relay_only: false,
                my_srflx: None,
                peer_server_public: None,
                server_public_dialed: Arc::new(AtomicBool::new(false)),
                answered: Arc::new(AtomicBool::new(false)),
                refused: Default::default(),
                probe: false,
                cancel: Arc::new(AtomicBool::new(false)),
            },
        );
    }

    /// Is there a usable link to `name` already (any route)?
    ///
    /// A LAN link whose binding no longer resolves is neither trusted nor
    /// `verified_name`d, so the warm/Proven matcher cannot see it. Match it by
    /// its own authenticated reservation instead: a live `ROUTE_LAN` transport whose reservation name
    /// is this device. This is identity for DEDUP only and grants no capability.
    pub fn has_link_to(&self, name: &str) -> bool {
        let devices = self.store_devices();
        crate::conn::link_reaches_in(self, name, &devices, &|secret: &str| self.store_secret_revoked(secret))
            || self.has_lan_link_to(name)
    }

    /// [`Conn::has_link_to`] against a device store snapshot (see
    /// [`crate::conn::warm_link_for_in`]): no store read, for a loop applying
    /// a plan read off the loop.
    pub fn has_link_to_in(&self, name: &str, devices: &[(String, String)], revoked_secrets: &std::collections::HashSet<String>) -> bool {
        crate::conn::link_reaches_in(self, name, devices, &|secret: &str| revoked_secrets.contains(secret))
            || self.has_lan_link_to(name)
    }

    fn has_lan_link_to(&self, name: &str) -> bool {
        self.links.iter().any(|(pid, link)| {
            link.direct
                && link.direct_route == lan::ROUTE_LAN
                && link
                    .lan_reservation_name()
                    .is_some_and(|reserved| reserved.eq_ignore_ascii_case(name))
                && self.link_liveness(pid).answering()
        })
    }

    /// Dial `name` over local discovery: its remembered addresses plus
    /// `extra` (from a beacon), minus anything carried by our own link to it.
    /// Returns how many addresses were dialed.
    ///
    /// Reads the remembered-address file: a loop that must not wait for the
    /// disk plans with [`dial_addrs`] off the loop and dials with
    /// [`Conn::lan_dial_to`].
    pub fn lan_dial(&self, name: &str, secret: &str, fleet: bool, extra: &[SocketAddr], owner: &dyn RouteOwner) -> usize {
        let Some(svc) = self.lan.as_ref() else { return 0 };
        let addrs = dial_addrs(&svc.store, name, extra, owner);
        self.lan_dial_to(name, secret, fleet, addrs)
    }

    /// Dial `name` at addresses already planned (see [`dial_addrs`]). No
    /// disk access: the dial itself runs as its own task. Returns how many
    /// addresses were dialed.
    pub fn lan_dial_to(&self, name: &str, secret: &str, fleet: bool, addrs: Vec<SocketAddr>) -> usize {
        let Some(svc) = self.lan.as_ref() else { return 0 };
        let n = addrs.len();
        if n > 0 {
            self.log.debug(&format!("lan: dialing {name} at {addrs:?}{}", if fleet { " (fleet key)" } else { "" }));
            svc.dial(LanKey { name: name.to_string(), secret: secret.to_string(), fleet }, addrs);
        }
        n
    }
}

/// The addresses to dial `name` at: `extra` (from a beacon), then its
/// remembered ones, minus anything carried by our own link to it. Reads
/// `lan-peers.json`, so a daemon loop calls it off the loop.
pub fn dial_addrs(store: &lan::LanStore, name: &str, extra: &[SocketAddr], owner: &dyn RouteOwner) -> Vec<SocketAddr> {
    let mut addrs: Vec<SocketAddr> = extra.to_vec();
    for a in store.dial_order(name) {
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    not_circular(name, addrs, owner)
}

/// A local discovery round planned off the loop: the device store as read
/// then (the paired devices, and which of them have a revoked record), so
/// the loop can tell which devices it already has a link to without a store
/// read ([`Conn::has_link_to_in`]), and the devices to dial.
#[derive(Debug, Clone, Default)]
pub struct DialPlan {
    pub devices: Vec<(String, String)>,
    pub revoked_secrets: std::collections::HashSet<String>,
    pub targets: Vec<DialTarget>,
}

/// One device a local-discovery round may dial, with the addresses planned
/// for it off the loop: a paired device by its pair secret, or a fleet
/// sibling by the fleet secret (`fleet`), whose link is then admitted only by
/// its fleet-hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialTarget {
    pub name: String,
    pub secret: String,
    pub fleet: bool,
    pub addrs: Vec<SocketAddr>,
}

/// Who a local discovery round may dial, and with which secret (#932). Every
/// paired device by its pair secret; and, while this device holds the fleet
/// secret, every sibling we still hold a record for (`siblings`, see
/// `RecvStore::sibling_dial_targets`) AND whose addresses we hold (`remembered`, only
/// ever learned from a link its fleet-hello proved, [`hello_identity`]). A
/// sibling whose record was removed (cut) or revoked is not dialed: its
/// remembered addresses outlive the record, and dialing it would only end in
/// a refused fleet-hello every round. The fleet-hello on a new link decides
/// again either way. A name with a pair secret is never also a fleet target.
/// `only` narrows the round to one device (a beacon). Pure.
pub fn dial_targets(
    devices: &[(String, String)],
    remembered: &[String],
    siblings: &[(String, [u8; 32])],
    fleet_rv: Option<&str>,
    key_revoked: &dyn Fn(&[u8; 32]) -> bool,
    only: Option<&str>,
) -> Vec<(String, String, bool)> {
    let wanted = |n: &str| only.is_none_or(|o| o.eq_ignore_ascii_case(n));
    let mut out: Vec<(String, String, bool)> = devices
        .iter()
        .filter(|(n, _)| wanted(n))
        .map(|(n, s)| (n.clone(), s.clone(), false))
        .collect();
    if let Some(rv) = fleet_rv {
        for name in remembered {
            let paired = devices.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
            let held = siblings.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
            if let Some((_, key)) = held {
                if !paired && wanted(name) && !key_revoked(key) {
                    out.push((name.clone(), rv.to_string(), true));
                }
            }
        }
    }
    out
}

/// Send our local-discovery hello on `pid` if its identity is proven
/// ([`hello_identity`]). A sibling's identity becomes proven at one of two
/// moments: its fleet-hello verifies against a record we already hold, or
/// the record its certificate names is written afterwards (first contact).
/// Both call this, so the hello goes out at whichever comes last. The write
/// is spawned: a peer-gated write never waits on the event loop.
pub fn hello_if_proven(conn: &Conn, pid: &str) {
    let Some(svc) = conn.lan.as_ref() else { return };
    if conn.link(pid).and_then(hello_identity).is_none() {
        return;
    }
    if let Some(t) = conn.transport_of(pid) {
        let hello = svc.hello_json();
        tokio::spawn(async move {
            let _ = t.send_control(&hello).await;
        });
    }
}

/// The proven name a link may exchange local-discovery hellos under (spec
/// section 8): its pair secret proved it (`trusted`), or its fleet-hello
/// verified a current certificate of our owner on this very link
/// ([`crate::conn::Link::fleet_proven`]). A link that only completed the
/// fleet-secret MAC has proven membership of the fleet, not who it is, and
/// gets None. Pure.
pub fn hello_identity(link: &crate::conn::Link) -> Option<&str> {
    if link.trusted || link.fleet_proven() {
        link.verified_name.as_deref()
    } else {
        None
    }
}

/// How long a LAN link opened with the fleet secret may stay unverified
/// before it is closed: the fleet-hello on a working link verifies in well
/// under a second, and the reservation behind it lives this long.
pub const LAN_FLEET_VERIFY_DEADLINE: Duration = Duration::from_secs(30);
/// Unverified fleet-keyed LAN links accepted from one address at a time. The
/// fleet secret is held by every member, a former one included, so holding
/// it may open links but must not open them without limit.
pub const LAN_UNVERIFIED_PER_ADDR: usize = 4;
/// Unverified fleet-keyed LAN links held at once from all addresses. At this
/// cap a new one evicts the OLDEST unverified link rather than being refused:
/// an honest sibling verifies in well under a second, so the oldest is the
/// stale or hostile one, and a holder of the fleet secret cannot keep the
/// listener full against siblings that arrive after it.
pub const LAN_UNVERIFIED_TOTAL: usize = 16;

/// Two far ends are the same source when they are the same address (a
/// v4-mapped v6 is its v4). Not a prefix: on a LAN every host shares one
/// IPv6 /64 (SLAAC, ULA and fe80::), so a /64 is the whole link there, and
/// counting it as one source let one holder of the fleet secret take every
/// sibling's slots. Pure.
pub fn same_source(a: IpAddr, b: IpAddr) -> bool {
    a.to_canonical() == b.to_canonical()
}

/// What to do with a new unverified fleet link from `from`, given the ones
/// held: (pid, far address, when it came up).
#[derive(Debug, PartialEq, Eq)]
pub enum UnverifiedAdmit {
    Admit,
    /// That address already holds its share: refused.
    Refuse,
    /// The total cap is reached: admit, closing this oldest one first.
    AdmitEvicting(String),
}

/// [`UnverifiedAdmit`] for a new link from `from`. Pure.
pub fn admit_unverified(held: &[(String, IpAddr, Instant)], from: IpAddr) -> UnverifiedAdmit {
    if held.iter().filter(|(_, ip, _)| same_source(*ip, from)).count() >= LAN_UNVERIFIED_PER_ADDR {
        return UnverifiedAdmit::Refuse;
    }
    if held.len() >= LAN_UNVERIFIED_TOTAL {
        if let Some((pid, _, _)) = held.iter().min_by_key(|(pid, _, at)| (*at, pid.clone())) {
            return UnverifiedAdmit::AdmitEvicting(pid.clone());
        }
    }
    UnverifiedAdmit::Admit
}

/// A LAN link that only the fleet secret opened and whose fleet-hello has not
/// verified: no pair-device binding, not pair-proven, and not admitted as a
/// sibling (`admit_fleet` never ran). A key proven on it by possession alone
/// does not verify it. A verified sibling whose record could not be written
/// has no name, and is still verified. Pure.
pub fn is_unverified_lan_fleet(link: &crate::conn::Link) -> bool {
    link.direct_route == lan::ROUTE_LAN
        && link.lan_binding.as_ref().is_some_and(|b| b.device.is_none())
        && !link.trusted
        && !link.fleet_admitted()
}

/// Such a link that has had `LAN_FLEET_VERIFY_DEADLINE` to verify. Pure.
pub fn lan_fleet_overdue(link: &crate::conn::Link, now: Instant) -> bool {
    is_unverified_lan_fleet(link)
        && link
            .established_at
            .is_some_and(|t| now.saturating_duration_since(t) >= LAN_FLEET_VERIFY_DEADLINE)
}

/// The unverified fleet-keyed LAN links held now, for [`admit_unverified`].
pub(crate) fn unverified_lan_fleet_held(conn: &Conn) -> Vec<(String, IpAddr, Instant)> {
    conn.links
        .iter()
        .filter(|(_, l)| is_unverified_lan_fleet(l))
        .filter_map(|(pid, l)| {
            let ip = l.transport.as_ref()?.remote_addr()?.ip();
            Some((pid.clone(), ip, l.established_at.unwrap_or_else(Instant::now)))
        })
        .collect()
}

/// Handle `Ev::Lan(Linked)` the same way in every loop: seed, then announce
/// the transport as `Ev::DirectReady`, which starts its reader only after the
/// ready event is queued (the order `UnreadTransport` exists to keep). An
/// inbound fleet-keyed link past its address's cap is closed unread; at the
/// total cap the oldest unverified one is closed to make room.
pub fn on_linked(conn: &mut Conn, tx: &UnboundedSender<Ev>, ev: LanEvent, log: &dyn crate::host::LogSink) {
    if let LanEvent::Linked { pid, name, secret, fleet, attempt, transport, remote, dialer } = ev {
        if fleet && !dialer {
            match admit_unverified(&unverified_lan_fleet_held(conn), remote.ip()) {
                UnverifiedAdmit::Admit => {}
                UnverifiedAdmit::Refuse => {
                    log.debug(&format!(
                        "lan: refused a fleet link from {remote}: {LAN_UNVERIFIED_PER_ADDR} unverified from that address"
                    ));
                    transport.transport().force_close();
                    return;
                }
                UnverifiedAdmit::AdmitEvicting(oldest) => {
                    log.debug(&format!("lan: {LAN_UNVERIFIED_TOTAL} unverified fleet links: closing the oldest, {oldest}"));
                    conn.retire_link(&oldest, crate::conn::DropReason::Refused);
                }
            }
        }
        // Only a link this end dialed is paced; one the peer dialed answers
        // its attempt. Closed before it is filed, so no end is counted.
        let role = if dialer { crate::conn::BuildRole::Start } else { crate::conn::BuildRole::Answer };
        if let crate::conn::Pace::NotBefore(at) = conn.may_build(&pid, role) {
            conn.note_build_paced(&pid, "a LAN link", at);
            transport.transport().force_close();
            return;
        }
        log.debug(&format!(
            "lan: {} {name} at {remote} ({pid})",
            if dialer { "linked to" } else { "accepted" }
        ));
        conn.seed_lan(&pid, &name, &secret, fleet, attempt);
        if dialer {
            conn.lan_dialed.insert(pid.clone());
        }
        transport.announce(tx, |t| Ev::DirectReady(pid, t, lan::ROUTE_LAN));
    }
}

/// Duplicate LAN links to one verified sibling. Both ends must keep the same
/// one, from facts both hold the same way.
///
/// When every link has a channel binding (every QUIC link does), the one kept
/// is the lowest binding: both ends of a connection derive the same exporter,
/// so they keep the same connection whoever dialed it and whatever pid each
/// end gave it. Which side dialed is not such a fact (a link met through a
/// reused mesh connection is recorded as dialed by neither end), and the
/// first by pid never is (each end names its links its own way): either
/// kept a different connection on each end, and both died.
///
/// Without bindings, the link the LOWER device key dialed, as before: a side
/// holding no link of that shape drops nothing, so a race never leaves the
/// pair with no link. `links` is (pid, we_dialed, channel binding). Pure.
pub fn lan_duplicates(links: &[(String, bool, Option<Vec<u8>>)], ours_is_lower: bool) -> Vec<String> {
    let keep = if links.iter().all(|(_, _, cb)| cb.is_some()) {
        links.iter().min_by(|a, b| a.2.cmp(&b.2))
    } else {
        links.iter().find(|(_, we_dialed, _)| *we_dialed == ours_is_lower)
    };
    let Some(keep) = keep else {
        return Vec::new();
    };
    links.iter().filter(|(p, _, _)| p != &keep.0).map(|(p, _, _)| p.clone()).collect()
}

/// The LAN links to the verified sibling `device_pub` this end should drop
/// ([`lan_duplicates`]), given our own certificate key. Only links a verified
/// fleet-hello admitted as that key count: a link that merely carries the
/// key, or proved it by possession alone, is neither kept nor dropped here.
pub fn lan_duplicates_for(conn: &Conn, our_pub: &[u8; 32], device_pub: &[u8; 32]) -> Vec<String> {
    let mut links: Vec<(String, bool, Option<Vec<u8>>)> = conn
        .links
        .iter()
        .filter(|(pid, l)| {
            l.direct_route == lan::ROUTE_LAN
                && l.fleet_admitted_key().as_ref() == Some(device_pub)
                && conn.link_liveness(pid).answering()
        })
        .map(|(p, l)| (p.clone(), conn.lan_dialed.contains(p), l.transport.as_ref().and_then(|t| t.channel_binding())))
        .collect();
    if links.len() < 2 {
        return Vec::new();
    }
    links.sort();
    lan_duplicates(&links, our_pub < device_pub)
}

/// Where a live direct link to a paired device has its far end.
pub enum FarEnd {
    /// A direct-QUIC link: its socket's remote address.
    Addr(IpAddr),
    /// A WebRTC link: the ICE-selected pair, read off the loop (`far_ips`),
    /// since webrtc-rs answers that asynchronously.
    Ice(Arc<filament_transport::net::Peer>),
}

/// The far end of every live link to a paired device, by its proven name:
/// the path local discovery re-dials when the server is unreachable. A LAN
/// link is left out (its address came from the store), and so is a fleet
/// link whose fleet-hello has not verified. A WebRTC link is listed
/// whatever ICE picked; `ice_far_ip` drops it when the pair is relayed.
pub fn direct_paths(conn: &Conn) -> Vec<(String, FarEnd)> {
    conn.links
        .iter()
        .filter(|(pid, l)| {
            l.direct_route != lan::ROUTE_LAN
                && l.lan_binding.is_none()
                && hello_identity(l).is_some()
                && conn.link_liveness(pid).answering()
        })
        .filter_map(|(_, l)| {
            let t = l.transport.as_ref()?;
            let far = if l.direct {
                FarEnd::Addr(t.remote_addr()?.ip())
            } else {
                FarEnd::Ice(l.peer.clone()?)
            };
            Some((l.verified_name.clone()?, far))
        })
        .collect()
}

/// The peer's address on an ICE-selected pair: a host, server-reflexive or
/// peer-reflexive candidate is where the peer was reached. None when either
/// end is a relay candidate (its address is the TURN server's, not the
/// peer's) or the address is not an IP (an mDNS name). Pure.
pub fn ice_far_ip(pair: &filament_transport::net::PathPair) -> Option<IpAddr> {
    if pair.relayed || pair.local_typ == "relay" || pair.remote_typ == "relay" {
        return None;
    }
    pair.remote_ip.parse().ok()
}

/// `direct_paths` resolved to addresses: a WebRTC link's selected pair is
/// read here, off the loop, each under webrtc-rs's own bound.
pub async fn far_ips(paths: Vec<(String, FarEnd)>) -> Vec<(String, IpAddr)> {
    let mut out = Vec::with_capacity(paths.len());
    for (name, far) in paths {
        let ip = match far {
            FarEnd::Addr(ip) => Some(ip),
            FarEnd::Ice(peer) => peer.path_detail().await.as_ref().and_then(ice_far_ip),
        };
        out.extend(ip.map(|ip| (name, ip)));
    }
    out
}

/// The secrets a LAN link may authenticate with: every LIVE paired device,
/// then the fleet secret when this device holds one (#932). Revoked records
/// may retain their pair secret in the store (`devices_load`), so they are
/// filtered here as well: a revoked device must not even complete the LAN MAC
/// handshake, not merely be declined later by the resolver or consent. The
/// fleet key proves membership only: a link it opens is born untrusted with
/// no capability (`adopt_direct`, `DirectAuthDomain::Fleet`) and is admitted
/// by its certificate in fleet-hello, exactly as a fleet link met through the
/// server is. Its name is the one no petname can be, so it never keys the
/// capability store.
pub fn keys(host: &dyn crate::host::HostServices, fleet_rv: Option<String>) -> Vec<LanKey> {
    let revoked = host.revoked_secrets();
    host.secret_holders()
        .into_iter()
        .filter(|(_, secret)| !revoked.contains(secret))
        .map(|(name, secret)| LanKey { name, secret, fleet: false })
        .chain(fleet_rv.map(|secret| LanKey { name: crate::limits::FLEET_LINK_NAME.to_string(), secret, fleet: true }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #965 review, r3: unverified fleet links are capped per ADDRESS (two
    /// hosts in one IPv6 /64, the whole LAN, are different sources), and at
    /// the total cap a new link evicts the oldest unverified one instead of
    /// being refused.
    #[test]
    fn unverified_fleet_links_are_capped_per_source_and_in_all() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        assert!(!same_source(a, b), "two hosts in one /64 are two sources");
        let v4: IpAddr = "192.168.1.4".parse().unwrap();
        assert!(same_source("::ffff:192.168.1.4".parse().unwrap(), v4));
        // One address holds its share: a fifth from it is refused, while a
        // neighbour in the same /64 is still admitted.
        let held: Vec<_> = (0..LAN_UNVERIFIED_PER_ADDR as u64).map(|i| (format!("a{i}"), a, at(i))).collect();
        assert_eq!(admit_unverified(&held, a), UnverifiedAdmit::Refuse);
        assert_eq!(admit_unverified(&held, b), UnverifiedAdmit::Admit);
        // The listener is full: a new link evicts the oldest, it is not refused.
        let full: Vec<_> = (0..LAN_UNVERIFIED_TOTAL as u64)
            .map(|i| (format!("p{i}"), IpAddr::from([10, 0, 0, i as u8 + 1]), at(100 - i)))
            .collect();
        let oldest = format!("p{}", LAN_UNVERIFIED_TOTAL - 1);
        assert_eq!(admit_unverified(&full, v4), UnverifiedAdmit::AdmitEvicting(oldest));
    }

    /// #932 review: two siblings that dialed each other hold two links each;
    /// both keep the one the lower key dialed and drop the other, and a side
    /// without that link drops nothing.
    #[test]
    fn duplicate_lan_links_keep_the_one_the_lower_key_dialed() {
        let ab = ("ab".to_string(), true, None); // we dialed it
        let ba = ("ba".to_string(), false, None); // they dialed it
        // We are lower: keep the link we dialed. They are higher: the same
        // physical link is one they accepted, and they keep it too.
        assert_eq!(lan_duplicates(&[ab.clone(), ba.clone()], true), vec!["ba".to_string()]);
        let their_ab = ("x".to_string(), false, None);
        let their_ba = ("y".to_string(), true, None);
        assert_eq!(lan_duplicates(&[their_ab, their_ba], false), vec!["y".to_string()]);
        // Only the other shape is held here (the kept link is still coming
        // up): nothing is dropped.
        assert!(lan_duplicates(&[ba.clone()], true).is_empty());
        assert!(lan_duplicates(&[ba.clone(), ("bb".to_string(), false, None)], true).is_empty());
    }

    /// Which side dialed a link is not a fact both ends hold alike: a link
    /// met through a reused mesh connection is recorded as dialed by neither
    /// end. The lower end then held no link "of the kept shape" and dropped
    /// nothing, the higher end dropped one, and the lower end placed an exec
    /// on the one being dropped (exec gate R on 638fb237). Both ends keep the
    /// same single link, the lowest channel binding, whoever dialed.
    #[test]
    fn both_ends_keep_the_same_single_lan_link_whoever_dialed() {
        let (c1, c2) = (Some(vec![1u8; 32]), Some(vec![2u8; 32]));
        let lower = [("a1".to_string(), false, c2.clone()), ("a2".to_string(), false, c1.clone())];
        let higher = [("b1".to_string(), false, c1.clone()), ("b2".to_string(), false, c2.clone())];
        let kept = |links: &[(String, bool, Option<Vec<u8>>)], lower_end: bool| -> Vec<Option<Vec<u8>>> {
            let dropped = lan_duplicates(links, lower_end);
            links.iter().filter(|(p, _, _)| !dropped.contains(p)).map(|(_, _, cb)| cb.clone()).collect()
        };
        assert_eq!(kept(&lower, true), vec![c1.clone()], "the lower end kept more than one link");
        assert_eq!(kept(&higher, false), vec![c1], "the higher end kept a different link");
    }

    /// Two links of the kept shape (the lower key dialed both: a re-dial
    /// raced its own first dial). Each end names its links by its own pids,
    /// so "the first by pid" kept a different connection on each end and both
    /// died (exec gate R, pty-resume V1). The one kept is the one with the
    /// lowest channel binding, which both ends of a connection derive alike.
    #[test]
    fn two_links_of_the_kept_shape_keep_the_same_connection_on_both_ends() {
        let (c1, c2) = (Some(vec![1u8; 32]), Some(vec![2u8; 32]));
        // The lower end dialed both; its pids sort with c2 first.
        let lower = [("a1".to_string(), true, c2.clone()), ("a2".to_string(), true, c1.clone())];
        // The higher end accepted both; its pids sort with c1 first.
        let higher = [("b1".to_string(), false, c1.clone()), ("b2".to_string(), false, c2.clone())];
        let kept = |links: &[(String, bool, Option<Vec<u8>>)], lower_end: bool| {
            let dropped = lan_duplicates(links, lower_end);
            links.iter().find(|(p, _, _)| !dropped.contains(p)).map(|(_, _, cb)| cb.clone()).unwrap()
        };
        assert_eq!(kept(&lower, true), kept(&higher, false), "the two ends kept different connections");
    }

    /// #932: a fleet sibling (no pair secret) whose addresses we hold is a
    /// dial target by the fleet secret, so siblings come back with no
    /// server. Without a fleet secret, or for a revoked record, it is not;
    /// a paired device is never dialed by the fleet secret.
    #[test]
    fn siblings_are_dialed_by_the_fleet_secret() {
        let devices = vec![("owner".to_string(), "pair-s".to_string())];
        let remembered = vec!["owner".to_string(), "sib".to_string(), "gone".to_string(), "cut".to_string()];
        // "cut" was removed from the store: its addresses outlive its record.
        let siblings = vec![("sib".to_string(), [1u8; 32]), ("gone".to_string(), [2u8; 32])];
        let revoked = |k: &[u8; 32]| *k == [2u8; 32];
        assert_eq!(
            dial_targets(&devices, &remembered, &siblings, Some("rv"), &revoked, None),
            vec![
                ("owner".to_string(), "pair-s".to_string(), false),
                ("sib".to_string(), "rv".to_string(), true),
            ]
        );
        assert_eq!(
            dial_targets(&devices, &remembered, &siblings, None, &revoked, None),
            vec![("owner".to_string(), "pair-s".to_string(), false)],
            "no fleet secret: no sibling target"
        );
        assert_eq!(
            dial_targets(&devices, &remembered, &siblings, Some("rv"), &revoked, Some("SIB")),
            vec![("sib".to_string(), "rv".to_string(), true)],
            "a beacon narrows the round to the sibling it came from"
        );
        assert!(dial_targets(&devices, &remembered, &siblings, Some("rv"), &revoked, Some("gone")).is_empty());
        assert!(dial_targets(&devices, &remembered, &siblings, Some("rv"), &revoked, Some("cut")).is_empty());
    }

    /// The route-ownership guard by itself: an address carried by the link to
    /// laptop is dropped only when dialing laptop. (Overlay addresses are not
    /// local-network candidates at all; the dial guard in the adapter drops
    /// them before any dial, see tunlion_lan::iface::lan_candidate.)
    #[test]
    fn ownership_guard_uses_stored_and_live_overlay_addresses() {
        let own = Ownership::build(
            vec![("laptop".to_string(), Some("fdf1:1af7:c30d::a".to_string()), Some("100.120.0.5".to_string()))],
            vec![("desktop".to_string(), "fdf1:1af7:c30d::b".parse().unwrap())],
        );
        let cands: Vec<SocketAddr> = vec![
            "[fdf1:1af7:c30d::a]:47821".parse().unwrap(),
            "100.120.0.5:47821".parse().unwrap(),
            "[fdf1:1af7:c30d::b]:47821".parse().unwrap(),
            "[::ffff:100.120.0.5]:47821".parse().unwrap(),
            "192.168.1.4:47821".parse().unwrap(),
        ];
        assert_eq!(
            not_circular("laptop", cands.clone(), &own),
            vec![cands[2], cands[4]],
            "laptop's own overlay addresses, v4-mapped included, are not dialed for laptop"
        );
        assert_eq!(not_circular("desktop", cands.clone(), &own), vec![cands[0], cands[1], cands[3], cands[4]]);
    }

    /// The off-loop plan keeps the beacon address first and applies the
    /// same circular-route guard the inline dial did.
    #[test]
    fn dial_addrs_puts_the_beacon_first_and_drops_circular_routes() {
        let dir = std::env::temp_dir().join(format!("lan-glue-dial-addrs-{}", std::process::id()));
        let store = lan::LanStore::new(&dir);
        let own = Ownership::build(vec![("laptop".to_string(), Some("fdf1:1af7:c30d::a".to_string()), None)], vec![]);
        let beacon: SocketAddr = "192.168.1.4:47821".parse().unwrap();
        let circular: SocketAddr = "[fdf1:1af7:c30d::a]:47821".parse().unwrap();
        assert_eq!(dial_addrs(&store, "laptop", &[beacon, circular], &own), vec![beacon]);
        assert_eq!(dial_addrs(&store, "laptop", &[], &own), Vec::<SocketAddr>::new());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
