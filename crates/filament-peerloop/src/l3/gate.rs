//! The inbound gate: the imperative shell around `tunlion_access`'s filter.
//!
//! Every packet a peer sends over its link passes through here before it is
//! written to the TUN, and every packet we send through a peer is recorded so
//! its return traffic is recognised. The rules themselves are all in
//! `tunlion_access` (one engine, one filter); this module only gathers what
//! they decide from: the peers on the overlay, this host's live interface
//! addresses, and the host's access inputs.
//!
//! Until the signed object store lands (design-access.md, step 3) the engine's
//! objects are derived here from what the daemon already knows, in one place
//! ([`View::build`]):
//!   - an owner-enrolled fleet device is an `Enrol` by owner proof; a device
//!     that joined by an invitation is a key-joined member; any other peer is
//!     an outsider this device paired;
//!   - an `expose`d port is a published service, granted to the peers its
//!     allowlist names (every peer when it names none);
//!   - each `advertise-routes` prefix is a route grant to Everyone (the
//!     devices enrolled with owner proof);
//!   - the `explicit-only` setting is the device's local switch, and owner
//!     devices default to it.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Instant;

use tunlion_access::filter::{self, Conntrack, Drop, Own};
use tunlion_access::{
    packet, Ask, Engine, Grant, GrantVerb, Grantee, Interfaces, Local, Object, Ports, Prefix, Signer, Target,
    World, FOREVER,
};

pub use crate::conn::PeerRelation;

/// The host facts the gate reads, refreshed every few seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostAccess {
    /// This device is in a fleet (owner, or a device enrolled into one).
    pub in_fleet: bool,
    /// This device holds the owner key.
    pub owner_device: bool,
    /// The `explicit-only` setting; `None` takes the default.
    pub explicit_only: Option<bool>,
    /// `expose`d ports and their peer allowlists (`None`: every peer).
    pub exposed: Vec<(u16, Option<Vec<String>>)>,
    /// `advertise-routes` prefixes.
    pub advertised: Vec<String>,
}

const ME: &str = "@self";
const OWNER: &str = "@owner";
const LEGACY_KEY: &str = "@invitation";

struct Peer {
    /// The sanitized petname, as `expose --peer` names it.
    name: String,
    addrs: Vec<IpAddr>,
    relation: PeerRelation,
}

/// The engine's inputs, rebuilt whenever a peer or a host fact changes.
struct View {
    objects: Vec<Object>,
    world: World,
    local: BTreeMap<String, Local>,
    now: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Port(u16),
    Route(IpAddr),
}

/// At most this many cached decisions before the cache is dropped.
const CACHE_MAX: usize = 4096;

struct State {
    peers: HashMap<String, Peer>,
    host: HostAccess,
    own: Own,
    subnets: Vec<Prefix>,
    view: Option<View>,
    cache: HashMap<(String, Key), bool>,
    ct: Conntrack<String>,
    drops: HashMap<String, [u64; Drop::ALL.len()]>,
}

pub struct Gate {
    epoch: Instant,
    state: Mutex<State>,
}

impl View {
    fn build(st: &State, now: i64) -> View {
        let owner = Signer::Credential(OWNER.into());
        let me = Signer::Device(ME.into());
        let mut objects = vec![
            Object::Genesis { cred: OWNER.into(), rank: 2, phrase: false },
            Object::Mesh { until: FOREVER, signer: owner.clone() },
        ];
        let in_fleet = st.host.in_fleet;
        if in_fleet {
            objects.push(Object::Enrol { device: ME.into(), until: FOREVER, signer: owner.clone() });
        }
        let mut key = false;
        let mut pids: Vec<&String> = st.peers.keys().collect();
        pids.sort();
        for pid in &pids {
            let p = &st.peers[*pid];
            match (p.relation, in_fleet) {
                (PeerRelation::Member, true) => {
                    objects.push(Object::Enrol { device: (*pid).clone(), until: FOREVER, signer: owner.clone() })
                }
                (PeerRelation::KeyJoined, true) => {
                    if !key {
                        key = true;
                        objects.push(Object::AuthKey {
                            key_id: LEGACY_KEY.into(),
                            groups: vec![],
                            uses: None,
                            expires: FOREVER,
                            ephemeral: false,
                            public: LEGACY_KEY.into(),
                            signer: owner.clone(),
                        });
                    }
                    objects.push(Object::Redeem {
                        key_id: LEGACY_KEY.into(),
                        device: (*pid).clone(),
                        nonce: 0,
                        at: 0,
                        signed_by: Some(LEGACY_KEY.into()),
                        recorder: ME.into(),
                    });
                }
                _ => objects.push(Object::Pair {
                    target: ME.into(),
                    subject: (*pid).clone(),
                    until: FOREVER,
                    introduced_by: None,
                    signer: me.clone(),
                }),
            }
        }
        for (port, allow) in &st.host.exposed {
            let service = format!("port-{port}");
            objects.push(Object::Publish { device: ME.into(), service: service.clone(), port: *port, signer: me.clone() });
            for pid in &pids {
                let named = match allow {
                    Some(list) if !list.is_empty() => list.iter().any(|n| crate::mesh::sanitize_host(n) == st.peers[*pid].name),
                    _ => true,
                };
                if named {
                    objects.push(Object::Grant(Grant {
                        from: Grantee::Device((*pid).clone()),
                        verb: GrantVerb::Connect,
                        target: Target::Service(ME.into(), service.clone()),
                        until: FOREVER,
                        signer: me.clone(),
                    }));
                }
            }
        }
        for prefix in st.host.advertised.iter().filter_map(|p| p.parse::<Prefix>().ok()) {
            objects.push(Object::Grant(Grant {
                from: Grantee::All,
                verb: GrantVerb::Route(prefix),
                target: Target::Device(ME.into()),
                until: FOREVER,
                signer: me.clone(),
            }));
        }
        let world = World {
            own_mesh: "fleet".into(),
            owner_devices: if st.host.owner_device { [ME.to_string()].into() } else { Default::default() },
            held_on: Default::default(),
            device_groups: Default::default(),
            // The host's own stack answers for ports nothing listens on.
            listening: [(ME.to_string(), Ports::Any)].into(),
            interfaces: [(ME.to_string(), Interfaces { addrs: st.own.addrs.clone(), subnets: st.subnets.clone() })].into(),
            overlays: st.own.overlays.clone(),
            window: 24 * 3600,
        };
        // Nothing yet tells this device when it last heard from its mesh (that
        // arrives with gossip, step 3), so it never pauses outsiders here.
        let local = [(
            ME.to_string(),
            Local { last_heard: now, explicit_only: st.host.explicit_only, ..Local::default() },
        )]
        .into();
        View { objects, world, local, now }
    }

    fn decide(&self, pid: &str, key: Key) -> bool {
        let e = Engine::new(&self.objects, &self.local, &self.world, self.now);
        match key {
            Key::Port(p) => e.port_allowed(ME, pid, p).0,
            Key::Route(a) => e.decide(ME, pid, &Ask::Route(a)).0,
        }
    }
}

impl Gate {
    /// `overlay` are this node's own overlay addresses; they are always ours,
    /// even on the userspace netstack where no interface carries them.
    pub fn new(overlay: Vec<IpAddr>) -> Gate {
        let overlays = [filament_overlay::prefix_cidr(), filament_overlay::prefix_v4_cidr()]
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect();
        Gate {
            epoch: Instant::now(),
            state: Mutex::new(State {
                peers: HashMap::new(),
                host: HostAccess::default(),
                own: Own { addrs: overlay, overlays },
                subnets: Vec::new(),
                view: None,
                cache: HashMap::new(),
                ct: Conntrack::default(),
                drops: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    fn invalidate(st: &mut State) {
        st.view = None;
        st.cache.clear();
    }

    pub fn peer_up(&self, pid: &str, name: &str, addrs: Vec<IpAddr>, relation: PeerRelation) {
        let mut st = self.lock();
        st.peers.insert(pid.to_string(), Peer { name: crate::mesh::sanitize_host(name), addrs, relation });
        Self::invalidate(&mut st);
    }

    pub fn set_relation(&self, pid: &str, relation: PeerRelation) {
        let mut st = self.lock();
        if let Some(p) = st.peers.get_mut(pid) {
            if p.relation != relation {
                p.relation = relation;
                Self::invalidate(&mut st);
            }
        }
    }

    pub fn rename(&self, pid: &str, name: &str) {
        let mut st = self.lock();
        if let Some(p) = st.peers.get_mut(pid) {
            p.name = crate::mesh::sanitize_host(name);
            Self::invalidate(&mut st);
        }
    }

    pub fn peer_gone(&self, pid: &str) {
        let mut st = self.lock();
        st.peers.remove(pid);
        Self::invalidate(&mut st);
    }

    /// New host facts and interface addresses. Always rebuilds, so a
    /// decision never outlives the refresh that follows it.
    pub fn refresh(&self, host: HostAccess, ifaces: (Vec<IpAddr>, Vec<Prefix>), overlay: &[IpAddr]) {
        let (mut addrs, subnets) = ifaces;
        for a in overlay {
            if !addrs.contains(a) {
                addrs.push(*a);
            }
        }
        let mut st = self.lock();
        st.host = host;
        st.own.addrs = addrs;
        st.subnets = subnets;
        Self::invalidate(&mut st);
    }

    /// Record a packet we are sending through `pid`.
    pub fn outbound(&self, pid: &str, pkt: &[u8]) {
        let Ok(p) = packet::parse(pkt) else { return };
        let now = self.secs();
        self.lock().ct.outbound(&pid.to_string(), &p, now);
    }

    /// May this packet from `pid` be written to the TUN?
    pub fn inbound(&self, pid: &str, pkt: &[u8]) -> bool {
        let now = self.secs();
        let mut guard = self.lock();
        let st = &mut *guard;
        let verdict = match packet::parse(pkt) {
            Err(_) => Err(Drop::Malformed),
            Ok(p) => match st.peers.get(pid) {
                None => Err(Drop::Source),
                Some(peer) => {
                    if st.view.is_none() {
                        st.view = Some(View::build(st, now as i64));
                    }
                    let view = st.view.as_ref().expect("built above");
                    if st.cache.len() > CACHE_MAX {
                        st.cache.clear();
                    }
                    let cache = RefCell::new(std::mem::take(&mut st.cache));
                    let ask = |k: Key| {
                        *cache.borrow_mut().entry((pid.to_string(), k)).or_insert_with(|| view.decide(pid, k))
                    };
                    let v = filter::check(
                        &pid.to_string(),
                        &peer.addrs,
                        &p,
                        &st.ct,
                        &st.own,
                        now,
                        |port| ask(Key::Port(port)),
                        |a| ask(Key::Route(a)),
                    );
                    st.cache = cache.into_inner();
                    v
                }
            },
        };
        match verdict {
            Ok(()) => true,
            Err(d) => {
                st.drops.entry(pid.to_string()).or_insert([0; Drop::ALL.len()])[d.index()] += 1;
                false
            }
        }
    }

    /// Drops per peer and reason, and the tracked flow count, for `status --json`.
    pub fn report(&self) -> serde_json::Value {
        let st = self.lock();
        let mut drops = serde_json::Map::new();
        for (pid, counts) in &st.drops {
            let name = st.peers.get(pid).map(|p| p.name.clone()).unwrap_or_else(|| pid.clone());
            let mut m = serde_json::Map::new();
            for d in Drop::ALL {
                if counts[d.index()] > 0 {
                    m.insert(d.as_str().into(), counts[d.index()].into());
                }
            }
            drops.insert(name, m.into());
        }
        serde_json::json!({ "drops": drops, "flows": st.ct.len() })
    }
}

/// Every address on every interface of this host, both families, and the
/// IPv4 subnets they sit on (for subnet broadcasts). Enumerated live.
#[cfg(unix)]
pub fn interface_addrs() -> (Vec<IpAddr>, Vec<Prefix>) {
    let (mut addrs, mut subnets) = (Vec::new(), Vec::new());
    // SAFETY: getifaddrs hands back a linked list we only read and then free
    // with freeifaddrs; every pointer is checked for null before use.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return (addrs, subnets);
        }
        let mut p = ifap;
        while !p.is_null() {
            let ifa = &*p;
            if !ifa.ifa_addr.is_null() {
                match i32::from((*ifa.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let a = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        addrs.push(IpAddr::V4(a));
                        if !ifa.ifa_netmask.is_null() {
                            let m = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                            let len = u32::from_be(m.sin_addr.s_addr).count_ones() as u8;
                            if let Some(n) = Prefix::new(IpAddr::V4(a), len) {
                                subnets.push(n);
                            }
                        }
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        addrs.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            p = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    (addrs, subnets)
}

/// Without enumeration, only the overlay and loopback are known to be ours;
/// any other destination then needs a route grant, which fails closed.
#[cfg(not(unix))]
pub fn interface_addrs() -> (Vec<IpAddr>, Vec<Prefix>) {
    (vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)], Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunlion_access::packet::build;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const ME4: &str = "198.18.0.2";
    const PEER4: &str = "198.18.0.7";

    fn gate(host: HostAccess, relation: PeerRelation) -> Gate {
        let g = Gate::new(vec![a(ME4)]);
        g.refresh(host, (vec![a(ME4), a("192.168.1.9"), a("127.0.0.1")], vec!["192.168.1.0/24".parse().unwrap()]), &[a(ME4)]);
        g.peer_up("pid1", "laptop", vec![a(PEER4), a("fdf1:1af7:c30d::7")], relation);
        g
    }

    fn syn(dport: u16) -> Vec<u8> {
        build::tcp(a(PEER4), 40000, a(ME4), dport)
    }

    #[test]
    fn a_paired_peer_reaches_only_exposed_ports() {
        let host = HostAccess { in_fleet: true, exposed: vec![(8080, None)], ..Default::default() };
        let g = gate(host, PeerRelation::Paired);
        assert!(g.inbound("pid1", &syn(8080)));
        assert!(!g.inbound("pid1", &syn(22)));
        assert!(!g.inbound("pid1", &build::tcp(a(PEER4), 40000, a("192.168.1.9"), 22)), "a LAN address is ours too");
        assert_eq!(g.report()["drops"]["laptop"]["port"], 2);
    }

    #[test]
    fn a_fleet_member_reaches_listeners_unless_the_device_is_explicit_only() {
        let host = HostAccess { in_fleet: true, ..Default::default() };
        assert!(gate(host.clone(), PeerRelation::Member).inbound("pid1", &syn(22)));
        let owner = HostAccess { owner_device: true, ..host.clone() };
        assert!(!gate(owner.clone(), PeerRelation::Member).inbound("pid1", &syn(22)), "owner devices default to explicit");
        let opened = HostAccess { explicit_only: Some(false), ..owner };
        assert!(gate(opened, PeerRelation::Member).inbound("pid1", &syn(22)));
        assert!(!gate(host, PeerRelation::KeyJoined).inbound("pid1", &syn(22)), "key-joined peers are explicit-only");
    }

    #[test]
    fn the_expose_allowlist_names_who_may_connect() {
        let host = HostAccess { in_fleet: true, exposed: vec![(8080, Some(vec!["other".into()]))], ..Default::default() };
        let g = gate(host.clone(), PeerRelation::Paired);
        assert!(!g.inbound("pid1", &syn(8080)));
        let host = HostAccess { exposed: vec![(8080, Some(vec!["laptop".into()]))], ..host };
        assert!(gate(host, PeerRelation::Paired).inbound("pid1", &syn(8080)));
    }

    #[test]
    fn routes_need_a_member_and_an_advertised_prefix_and_never_reach_our_addresses() {
        let host = HostAccess { in_fleet: true, advertised: vec!["10.66.0.0/24".into()], ..Default::default() };
        let to = |d: &str| build::tcp(a(PEER4), 40000, a(d), 80);
        let g = gate(host.clone(), PeerRelation::Member);
        assert!(g.inbound("pid1", &to("10.66.0.5")));
        assert!(!g.inbound("pid1", &to("10.67.0.5")));
        assert!(!g.inbound("pid1", &to("198.18.0.9")), "another overlay address");
        let g = gate(host.clone(), PeerRelation::Paired);
        assert!(!g.inbound("pid1", &to("10.66.0.5")), "outsiders route nothing");
        let wide = HostAccess { advertised: vec!["0.0.0.0/0".into()], ..host };
        let g = gate(wide, PeerRelation::Member);
        assert!(g.inbound("pid1", &to("8.8.8.8")));
        assert!(!g.inbound("pid1", &to("192.168.1.255")), "a subnet broadcast");
        assert!(!g.inbound("pid1", &to("224.0.0.251")));
    }

    #[test]
    fn spoofed_sources_drop_and_our_own_flows_return() {
        let host = HostAccess { in_fleet: true, owner_device: true, ..Default::default() };
        let g = gate(host, PeerRelation::Member);
        assert!(!g.inbound("pid1", &build::tcp(a("8.8.8.8"), 443, a(ME4), 50000)));
        g.outbound("pid1", &build::tcp(a(ME4), 50000, a("8.8.8.8"), 443));
        assert!(g.inbound("pid1", &build::tcp(a("8.8.8.8"), 443, a(ME4), 50000)));
        g.outbound("pid1", &build::tcp(a(ME4), 51000, a(PEER4), 22));
        assert!(g.inbound("pid1", &build::tcp(a(PEER4), 22, a(ME4), 51000)), "reply to our ssh");
        assert!(!g.inbound("pid1", &[0x45, 0, 0]));
        assert!(!g.inbound("unknown", &syn(22)));
        let r = g.report();
        assert_eq!(r["drops"]["laptop"]["source"], 1);
        assert_eq!(r["drops"]["laptop"]["malformed"], 1);
    }
}
