//! The inbound gate: the imperative shell around `tunlion_access`'s filter.
//!
//! Every packet a peer sends over its link passes through here before it is
//! written to the TUN, and every packet we send through a peer is recorded so
//! its return traffic is recognised. The rules themselves are all in
//! `tunlion_access` (one engine, one filter); this module only gathers what
//! they decide from: the peers on the overlay, this host's live interface
//! addresses, and the host's access inputs.
//!
//! The engine's inputs come from this device's verified access store
//! ([`View::build`]). With no store, or no readable device key, the view holds
//! no objects and every packet that needs a decision is dropped: the overlay
//! fails closed exactly as the daemon gates do.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tunlion_access::filter::{self, Conntrack, Drop, Own};
use tunlion_access::packet::Body;
use tunlion_access::{packet, Ask, Engine, Interfaces, Local, Object, Ports, Prefix, World};

use super::sockets;
use crate::access_store::{self, LocalState};

/// The host facts the gate reads, refreshed every few seconds.
#[derive(Clone, Debug, Default)]
pub struct HostAccess {
    /// This device's 32-byte Ed25519 key.
    pub self_key: Option<[u8; 32]>,
    /// Verified signed object store. When `Some`, the gate evaluates directly
    /// from these objects via `access_store::bridge_store`.
    pub store: Option<Arc<tunlion_objects::Store>>,
    /// Device-local access state (`last_heard`, `explicit_only`, `never`, etc.).
    pub local: LocalState,
    /// Current UTC epoch seconds (combined with `time_floor`).
    pub now_utc: u64,
}

struct Peer {
    /// The sanitized petname, for the drop report.
    name: String,
    addrs: Vec<IpAddr>,
    device_key: Option<[u8; 32]>,
}

/// The engine's inputs, rebuilt whenever a peer or a host fact changes.
struct View {
    self_id: String,
    objects: Vec<Object>,
    world: World,
    local: BTreeMap<String, Local>,
    now: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Port(u16),
    /// A port on localhost: one of our loopback addresses, or a port our
    /// overlay address relays there (rule 6 excludes localhost).
    LoopbackPort(u16),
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
    /// The `access_gate::relayed_generation` that `own.relayed` was read at.
    relayed_gen: Option<u64>,
}

pub struct Gate {
    epoch: Instant,
    state: Mutex<State>,
    /// The fresh lookup of bound sockets (CONTRACT A8). Injectable so a test
    /// can state exactly what is bound, and `Err` fails closed.
    scan: Arc<dyn Fn() -> sockets::Snapshot + Send + Sync>,
    /// Connections already admitted by an exact overlay bind, with when. The
    /// key is the connection (peer, local address, protocol, port, source
    /// port), so a NEW connection always makes a fresh lookup and only the
    /// rest of one connection rides the cache.
    overlay_flows: std::sync::Mutex<HashMap<(String, IpAddr, u8, u16, u16), u64>>,
}

impl View {
    /// No store, or a store without a readable device key: no objects, so the
    /// engine allows nothing that needs a decision.
    fn fail_closed(st: &State) -> View {
        View {
            self_id: String::new(),
            objects: Vec::new(),
            world: World {
                own_mesh: String::new(),
                device_groups: Default::default(),
                listening: Default::default(),
                interfaces: Default::default(),
                overlays: st.own.overlays.clone(),
                window: 0,
            },
            local: BTreeMap::new(),
            now: 0,
        }
    }

    fn build(st: &State) -> View {
        let (Some(store), Some(self_key)) = (&st.host.store, st.host.self_key) else {
            return Self::fail_closed(st);
        };
        let self_id = access_store::device_id(&self_key);
        let engine_now =
            crate::access_gate::engine_now(st.host.now_utc, store, Some(&self_key), &st.host.local);
        let now = engine_now.unwrap_or(0);
        let listening = [(self_id.clone(), Ports::Any)].into();
        let interfaces = [(
            self_id.clone(),
            Interfaces { addrs: st.own.addrs.clone(), subnets: st.subnets.clone() },
        )]
        .into();
        let mut b = access_store::bridge_store(
            store,
            Some(&self_key),
            &st.host.local,
            listening,
            interfaces,
            st.own.overlays.clone(),
            now,
        );
        if engine_now.is_none() {
            // Neither RTC nor trusted store floor is available: nothing
            // time-bound can be judged, so the view allows nothing (the same
            // rule as access_gate::decide_in).
            b.objects.clear();
        }
        View {
            self_id,
            objects: b.objects,
            world: b.world,
            local: b.local,
            now: now.min(i64::MAX as u64) as i64,
        }
    }

    fn decide(&self, peer_key: Option<[u8; 32]>, key: Key) -> bool {
        let Some(dk) = peer_key else {
            return false;
        };
        if self.self_id.is_empty() {
            return false;
        }
        let subject = access_store::device_id(&dk);
        let e = Engine::new(&self.objects, &self.local, &self.world, self.now);
        match key {
            Key::Port(p) => e.port_allowed(&self.self_id, &subject, p).0,
            Key::LoopbackPort(p) => e.decide(&self.self_id, &subject, &Ask::Connect(tunlion_access::Service::Loopback(p))).0,
            Key::Route(a) => e.decide(&self.self_id, &subject, &Ask::Route(a)).0,
        }
    }

    /// The audience of a port published by binding it to our overlay address:
    /// an owner-enrolled member of the same mesh (CONTRACT A8).
    fn may_reach_published(&self, peer_key: Option<[u8; 32]>) -> bool {
        let Some(dk) = peer_key else {
            return false;
        };
        if self.self_id.is_empty() {
            return false;
        }
        let subject = access_store::device_id(&dk);
        Engine::new(&self.objects, &self.local, &self.world, self.now)
            .may_reach_published(&self.self_id, &subject)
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
                own: Own { addrs: overlay, overlays, relayed: Vec::new() },
                subnets: Vec::new(),
                view: None,
                cache: HashMap::new(),
                ct: Conntrack::default(),
                drops: HashMap::new(),
                relayed_gen: None,
            }),
            scan: Arc::new(sockets::snapshot),
            overlay_flows: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Replace the bound-socket lookup (tests state what is bound). `Err`
    /// fails closed, the same as a platform that cannot enumerate sockets.
    pub fn set_scanner(&mut self, scan: Arc<dyn Fn() -> sockets::Snapshot + Send + Sync>) {
        self.scan = scan;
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

    pub fn peer_up(
        &self,
        pid: &str,
        name: &str,
        addrs: Vec<IpAddr>,
        device_key: Option<[u8; 32]>,
    ) {
        let mut st = self.lock();
        st.peers.insert(pid.to_string(), Peer { name: crate::mesh::sanitize_host(name), addrs, device_key });
        Self::invalidate(&mut st);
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

    /// A fresh answer for a new connection to one of our EXACT overlay
    /// addresses: is a socket bound to that address, family, protocol and
    /// port, and may this peer reach a port this device publishes? The flow is
    /// remembered, so later packets of the same connection do not scan again
    /// (the connection carries the decision). `Err` from the platform fails
    /// closed: nothing is auto-published where the sockets cannot be read.
    fn overlay_admits(&self, pid: &str, p: &packet::Packet, now: u64, peer_key: Option<[u8; 32]>) -> bool {
        let Body::Ports { proto, sport, dport } = p.body else { return false };
        {
            let st = self.lock();
            let exact = st.own.addrs.contains(&p.dst) && st.own.overlays.iter().any(|x| x.contains(p.dst));
            if !exact || st.own.relayed.contains(&dport) {
                return false;
            }
        }
        let key = (pid.to_string(), p.dst, proto, dport, sport);
        let idle = if proto == packet::TCP { filter::TCP_IDLE } else { filter::OTHER_IDLE };
        {
            let flows = self.overlay_flows.lock().unwrap_or_else(|e| e.into_inner());
            if flows.get(&key).is_some_and(|t| now.saturating_sub(*t) <= idle) {
                return true;
            }
        }
        let audience = {
            let mut st = self.lock();
            let built = if st.view.is_none() { Some(View::build(&st)) } else { None };
            if let Some(v) = built {
                st.view = Some(v);
            }
            st.view.as_ref().expect("built above").may_reach_published(peer_key)
        };
        let scan = Arc::clone(&self.scan);
        let bound = audience
            && scan().is_ok_and(|l| l.iter().any(|b| b.addr == p.dst && b.proto == proto && b.port == dport));
        if bound {
            let mut flows = self.overlay_flows.lock().unwrap_or_else(|e| e.into_inner());
            if flows.len() > 4096 {
                flows.clear();
            }
            flows.insert(key, now);
        }
        bound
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
        // The fresh overlay-bind question is asked BEFORE the state lock (it
        // reads the host's socket table) and only for a flow not yet admitted.
        let parsed = packet::parse(pkt);
        let peer_key = {
            let st = self.lock();
            st.peers.get(pid).and_then(|p| p.device_key)
        };
        let bound = match &parsed {
            Ok(p) => self.overlay_admits(pid, p, now, peer_key),
            Err(_) => false,
        };
        let mut guard = self.lock();
        let st = &mut *guard;
        // The relayed ports change the question, never a cached answer: the
        // cache is keyed by the question.
        let gen = crate::access_gate::relayed_generation();
        if st.relayed_gen != Some(gen) {
            st.own.relayed = crate::access_gate::relayed_ports();
            st.relayed_gen = Some(gen);
        }
        let verdict = match parsed {
            Err(_) => Err(Drop::Malformed),
            Ok(p) => match st.peers.get(pid) {
                None => Err(Drop::Source),
                Some(peer) => {
                    let peer_addrs = peer.addrs.clone();
                    let peer_key = peer.device_key;
                    if st.view.is_none() {
                        st.view = Some(View::build(st));
                    }
                    let view = st.view.as_ref().expect("built above");
                    if st.cache.len() > CACHE_MAX {
                        st.cache.clear();
                    }
                    let cache = RefCell::new(std::mem::take(&mut st.cache));
                    let ask = |k: Key| {
                        *cache
                            .borrow_mut()
                            .entry((pid.to_string(), k))
                            .or_insert_with(|| view.decide(peer_key, k))
                    };
                    let v = filter::check(
                        &pid.to_string(),
                        &peer_addrs,
                        &p,
                        &st.ct,
                        &st.own,
                        now,
                        |port, localhost| ask(if localhost { Key::LoopbackPort(port) } else { Key::Port(port) }),
                        |_, _, _| bound,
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

    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tunlion_objects::{
        owner_fingerprint, CredKind, Credential, Grant as OGrant, GrantVerb as OVerb, Grantee as OGrantee,
        Object as OObject, Prefix as ObjPrefix, PublicKey, Signed, Store, Target as OTarget,
    };
    use tunlion_owner_proof::phrase::RecoveryPhrase;
    use tunlion_owner_proof::OwnerVerifier;

    fn gen_kp() -> (Ed25519KeyPair, [u8; 32]) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    /// A mesh whose phrase enrolled this device (`me`), with this device's
    /// own signing key for device-layer objects (publish, pair, grants here).
    struct Mesh {
        phrase: RecoveryPhrase,
        me_kp: Ed25519KeyPair,
        me: [u8; 32],
        store: Store,
    }

    impl Mesh {
        fn new() -> Mesh {
            let phrase = RecoveryPhrase::generate().unwrap();
            let (me_kp, me) = gen_kp();
            let mut m = Mesh { store: Store::new(owner_fingerprint(&phrase.signing_key().public_key())), phrase, me_kp, me };
            let cred = Credential {
                kind: CredKind::Phrase,
                key: m.phrase.signing_key().public_key(),
                label: "paper".into(),
                held_on: None,
            };
            m.owner(OObject::Genesis { cred });
            m.owner(OObject::Mesh { window: 3600, until: None });
            m.owner(OObject::Enrol { device: me, until: None });
            m
        }
        fn owner(&mut self, obj: OObject) {
            let sk = self.phrase.signing_key();
            let bytes = Signed::sign(obj, sk.public_key(), |m| sk.sign(m).to_vec()).encode();
            self.store.insert(&bytes, &OwnerVerifier::tunlion()).unwrap();
        }
        fn here(&mut self, obj: OObject) -> [u8; 32] {
            let signed = Signed::sign(obj, PublicKey::ed25519(self.me), |m| self.me_kp.sign(m).as_ref().to_vec());
            self.store.insert(&signed.encode(), &OwnerVerifier::tunlion()).unwrap();
            signed.hash()
        }
        fn publish(&mut self, port: u16) {
            self.here(OObject::Publish { service: "web".into(), port });
        }
        /// A connect grant made under the pair `intro`.
        fn connect(&mut self, to: OGrantee, intro: [u8; 32]) {
            self.here(OObject::Grant(OGrant {
                intro: Some(intro),
                from: to,
                verb: OVerb::Connect,
                target: OTarget::Service(self.me, "web".into()),
                until: None,
            }));
        }
        fn route(&mut self, cidr: &str, len: u8) {
            let prefix = ObjPrefix::new(cidr.parse().unwrap(), len).unwrap();
            self.here(OObject::Grant(OGrant {
                intro: None,
                from: OGrantee::All,
                verb: OVerb::Route(prefix),
                target: OTarget::Device(self.me),
                until: None,
            }));
        }
        /// A gate over this store (heard from the mesh just now), with one
        /// peer `pid1` named laptop holding `peer`.
        fn gate(&self, explicit_only: Option<bool>, peer: [u8; 32]) -> Gate {
            let g = Gate::new(vec![a(ME4)]);
            let host = HostAccess {
                self_key: Some(self.me),
                store: Some(Arc::new(self.store.clone())),
                local: LocalState { last_heard: 2000, explicit_only, ..Default::default() },
                now_utc: 2500,
            };
            g.refresh(host, (vec![a(ME4), a("192.168.1.9"), a("127.0.0.1")], vec!["192.168.1.0/24".parse().unwrap()]), &[a(ME4)]);
            g.peer_up("pid1", "laptop", vec![a(PEER4), a("fdf1:1af7:c30d::7")], Some(peer));
            g
        }
    }

    fn syn(dport: u16) -> Vec<u8> {
        build::tcp(a(PEER4), 40000, a(ME4), dport)
    }

    #[test]
    fn a_paired_peer_reaches_only_published_and_granted_ports() {
        let mut m = Mesh::new();
        let (_, out) = gen_kp();
        let pair = m.here(OObject::Pair { subject: out, until: None, introduced_by: None });
        m.publish(8080);
        m.connect(OGrantee::Device(out), pair);
        let g = m.gate(None, out);
        assert!(g.inbound("pid1", &syn(8080)));
        assert!(!g.inbound("pid1", &syn(22)));
        assert!(!g.inbound("pid1", &build::tcp(a(PEER4), 40000, a("192.168.1.9"), 22)), "a LAN address is ours too");
        assert_eq!(g.report()["drops"]["laptop"]["port"], 2);
    }

    #[test]
    fn an_enrolled_device_reaches_listeners_unless_this_device_is_explicit_only() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None });
        assert!(m.gate(Some(false), mem).inbound("pid1", &syn(22)));
        assert!(!m.gate(Some(true), mem).inbound("pid1", &syn(22)), "explicit-only takes the LAN rule away");
        let (_, stranger) = gen_kp();
        assert!(!m.gate(Some(false), stranger).inbound("pid1", &syn(22)), "an unknown key reaches nothing");
    }

    #[test]
    fn a_connect_grant_names_who_may_connect() {
        let mut m = Mesh::new();
        let (_, out) = gen_kp();
        let (_, other) = gen_kp();
        let pair = m.here(OObject::Pair { subject: out, until: None, introduced_by: None });
        m.publish(8080);
        m.connect(OGrantee::Device(other), pair);
        assert!(!m.gate(None, out).inbound("pid1", &syn(8080)));
        m.connect(OGrantee::Device(out), pair);
        assert!(m.gate(None, out).inbound("pid1", &syn(8080)));
    }

    #[test]
    fn routes_need_an_enrolled_device_and_a_route_grant_and_never_reach_our_addresses() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        let (_, out) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None });
        m.here(OObject::Pair { subject: out, until: None, introduced_by: None });
        m.route("10.66.0.0", 24);
        let to = |d: &str| build::tcp(a(PEER4), 40000, a(d), 80);
        let g = m.gate(None, mem);
        assert!(g.inbound("pid1", &to("10.66.0.5")));
        assert!(!g.inbound("pid1", &to("10.67.0.5")));
        assert!(!g.inbound("pid1", &to("198.18.0.9")), "another overlay address");
        assert!(!m.gate(None, out).inbound("pid1", &to("10.66.0.5")), "outsiders route nothing");
        m.route("0.0.0.0", 0);
        let g = m.gate(None, mem);
        assert!(g.inbound("pid1", &to("8.8.8.8")));
        assert!(!g.inbound("pid1", &to("192.168.1.255")), "a subnet broadcast");
        assert!(!g.inbound("pid1", &to("224.0.0.251")));
    }

    #[test]
    fn spoofed_sources_drop_and_our_own_flows_return() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None });
        let g = m.gate(Some(true), mem);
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

    /// No access store: the overlay builds no rules of its own. A peer that
    /// proved a key (a fleet member under the old rules) is dropped on 22,
    /// on a route, and anywhere else that needs a decision.
    #[test]
    fn no_store_drops_every_peer_even_a_proven_member() {
        let (_, mem) = gen_kp();
        let (_, me) = gen_kp();
        let g = Gate::new(vec![a(ME4)]);
        let host = HostAccess { self_key: Some(me), store: None, local: LocalState::default(), now_utc: 2500 };
        g.refresh(host, (vec![a(ME4), a("192.168.1.9")], vec!["192.168.1.0/24".parse().unwrap()]), &[a(ME4)]);
        g.peer_up("mem", "member", vec![a(PEER4)], Some(mem));
        assert!(!g.inbound("mem", &syn(22)));
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a("10.66.0.5"), 80)));
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a("192.168.1.9"), 8080)));
        assert_eq!(g.report()["drops"]["member"]["port"], 2);
    }

    #[test]
    fn store_backed_gate_enforces_enrol_publish_grant_route_freeze_and_fail_closed() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tunlion_objects::{
            authkey_seed, owner_fingerprint, redeem_bytes, CredKind, Credential, Grant,
            GrantVerb, Grantee, KeyId, Object, Prefix as ObjPrefix, PublicKey, Signed, Store,
            Target,
        };
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        use tunlion_owner_proof::OwnerVerifier;

        fn gen_kp() -> (Ed25519KeyPair, [u8; 32]) {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            (kp, pk)
        }
        fn sign_p(p: &RecoveryPhrase, obj: Object) -> Vec<u8> {
            let sk = p.signing_key();
            Signed::sign(obj, sk.public_key(), |m| sk.sign(m).to_vec()).encode()
        }
        fn sign_d(kp: &Ed25519KeyPair, dk: [u8; 32], obj: Object) -> Vec<u8> {
            Signed::sign(obj, PublicKey::ed25519(dk), |m| kp.sign(m).as_ref().to_vec()).encode()
        }

        let phrase = RecoveryPhrase::generate().unwrap();
        let root = owner_fingerprint(&phrase.signing_key().public_key());
        let (me_kp, me_dev) = gen_kp();
        let (_mem_kp, mem_dev) = gen_kp();
        let (_ci_kp, ci_dev) = gen_kp();
        let (_out_kp, out_dev) = gen_kp();

        let v = OwnerVerifier::tunlion();
        let mut store = Store::new(root);
        store
            .insert(
                &sign_p(
                    &phrase,
                    Object::Genesis {
                        cred: Credential {
                            kind: CredKind::Phrase,
                            key: phrase.signing_key().public_key(),
                            label: "paper".into(),
                            held_on: None,
                        },
                    },
                ),
                &v,
            )
            .unwrap();
        store.insert(&sign_p(&phrase, Object::Mesh { window: 3600, until: None }), &v).unwrap();
        store.insert(&sign_p(&phrase, Object::Enrol { device: me_dev, until: None }), &v).unwrap();
        store.insert(&sign_p(&phrase, Object::Enrol { device: mem_dev, until: None }), &v).unwrap();

        // Publish 8096 and grant connect to ci group and outsider.
        store
            .insert(&sign_d(&me_kp, me_dev, Object::Publish { service: "jellyfin".into(), port: 8096 }), &v)
            .unwrap();
        store
            .insert(
                &sign_d(
                    &me_kp,
                    me_dev,
                    Object::Grant(Grant {
                        intro: None,
                        from: Grantee::Group("ci".into()),
                        verb: GrantVerb::Connect,
                        target: Target::Service(me_dev, "jellyfin".into()),
                        until: None,
                    }),
                ),
                &v,
            )
            .unwrap();
        let out_pair = sign_d(&me_kp, me_dev, Object::Pair { subject: out_dev, until: None, introduced_by: None });
        store.insert(&out_pair, &v).unwrap();
        store
            .insert(
                &sign_d(
                    &me_kp,
                    me_dev,
                    Object::Grant(Grant {
                        intro: Some(Signed::decode(&out_pair).unwrap().hash()),
                        from: Grantee::Device(out_dev),
                        verb: GrantVerb::Connect,
                        target: Target::Service(me_dev, "jellyfin".into()),
                        until: None,
                    }),
                ),
                &v,
            )
            .unwrap();

        // Route grant for Everyone (owner-enrolled mem_dev).
        store
            .insert(
                &sign_d(
                    &me_kp,
                    me_dev,
                    Object::Grant(Grant {
                        intro: None,
                        from: Grantee::All,
                        verb: GrantVerb::Route(ObjPrefix::new("10.66.0.0".parse().unwrap(), 24).unwrap()),
                        target: Target::Device(me_dev),
                        until: None,
                    }),
                ),
                &v,
            )
            .unwrap();

        // AuthKey + real Ed25519 redemption for ci_dev.
        let key_id: KeyId = [3u8; 8];
        let secret = [4u8; 16];
        let ak_kp = Ed25519KeyPair::from_seed_unchecked(&authkey_seed(&key_id, &secret)).unwrap();
        let ak_pub: [u8; 32] = ak_kp.public_key().as_ref().try_into().unwrap();
        store
            .insert(
                &sign_p(
                    &phrase,
                    Object::AuthKey {
                        key_id,
                        public: ak_pub,
                        groups: vec!["ci".into()],
                        uses: Some(1),
                        expires: 100_000,
                        ephemeral: false,
                    },
                ),
                &v,
            )
            .unwrap();
        let proof: [u8; 64] = ak_kp
            .sign(&redeem_bytes(&key_id, &ci_dev, 11, 1000))
            .as_ref()
            .try_into()
            .unwrap();
        store
            .insert(
                &sign_d(
                    &me_kp,
                    me_dev,
                    Object::Redeem { key_id, device: ci_dev, nonce: 11, at: 1000, proof },
                ),
                &v,
            )
            .unwrap();

        let mut g = Gate::new(vec![a(ME4)]);
        let local = LocalState { last_heard: 2000, ..Default::default() };
        let host = HostAccess {
            self_key: Some(me_dev),
            store: Some(Arc::new(store.clone())),
            local: local.clone(),
            now_utc: 2500,
            ..Default::default()
        };
        let ifaces = (
            vec![a(ME4), a("192.168.1.9"), a("127.0.0.1")],
            vec!["192.168.1.0/24".parse().unwrap()],
        );
        g.refresh(host.clone(), ifaces.clone(), &[a(ME4)]);
        g.peer_up("mem", "member", vec![a(PEER4)], Some(mem_dev));
        g.peer_up("ci", "runner", vec![a("198.18.0.8")], Some(ci_dev));
        g.peer_up("out", "guest", vec![a("198.18.0.9")], Some(out_dev));
        g.peer_up("nokey", "nokey", vec![a("198.18.0.10")], None);

        // Owner-enrolled member reaches LAN port 22 and granted route 10.66.0.5.
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 22)));
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a("10.66.0.5"), 80)));
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a("192.168.1.255"), 80)));

        // A service bound exactly to this device's overlay address publishes to
        // the member with no grant at all (CONTRACT A8). The lookup is fresh per
        // connection, and only an exact address counts.
        let exact = Arc::new(|| Ok(vec![sockets::BoundSocket { addr: a(ME4), proto: packet::TCP, port: 8443 }]));
        g.set_scanner(exact);
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 8443)), "an exact overlay bind publishes");
        assert!(
            !g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a(ME4), 8446)),
            "a key-joined peer is not the published audience"
        );
        assert!(
            !g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 8447)),
            "an unbound port is still refused on an explicit-only device"
        );
        let wildcard = Arc::new(|| Ok(vec![sockets::BoundSocket { addr: a("0.0.0.0"), proto: packet::TCP, port: 8444 }]));
        g.set_scanner(wildcard);
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 8444)), "a wildcard bind publishes nothing");
        let unavailable: Arc<dyn Fn() -> sockets::Snapshot + Send + Sync> = Arc::new(|| Err("no socket table".into()));
        g.set_scanner(unavailable);
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 8445)), "a platform that cannot say publishes nothing");

        // Key-joined peer reaches granted 8096, denied port 22 and routes.
        assert!(g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a(ME4), 8096)));
        assert!(!g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a(ME4), 22)));
        assert!(!g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a("10.66.0.5"), 80)));

        // Paired outsider reaches granted 8096 while heard recently, never routes.
        assert!(g.inbound("out", &build::tcp(a("198.18.0.9"), 40000, a(ME4), 8096)));
        assert!(!g.inbound("out", &build::tcp(a("198.18.0.9"), 40000, a("10.66.0.5"), 80)));

        // Peer without device_key fails closed when store is active.
        assert!(!g.inbound("nokey", &build::tcp(a("198.18.0.10"), 40000, a(ME4), 8096)));

        // Fail-closed for outsiders when last_heard is older than window (3600s).
        g.refresh(HostAccess { now_utc: 7000, ..host.clone() }, ifaces.clone(), &[a(ME4)]);
        assert!(!g.inbound("out", &build::tcp(a("198.18.0.9"), 40000, a(ME4), 8096)));
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 22)));

        // Freeze mem_dev -> all packets from mem are dropped immediately.
        store.insert(&sign_p(&phrase, Object::Freeze { device: mem_dev }), &v).unwrap();
        g.refresh(HostAccess { store: Some(Arc::new(store.clone())), ..host.clone() }, ifaces.clone(), &[a(ME4)]);
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 22)));
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a("10.66.0.5"), 80)));

        // When a store is present without self_key, build a fail-closed empty view.
        let g_nokey = Gate::new(vec![a(ME4)]);
        g_nokey.refresh(
            HostAccess {
                self_key: None,
                store: Some(Arc::new(store)),
                ..Default::default()
            },
            ifaces,
            &[a(ME4)],
        );
        g_nokey.peer_up("mem", "member", vec![a(PEER4)], Some(mem_dev));
        assert!(
            !g_nokey.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 8096)),
            "present store without self_key must fail closed"
        );
    }
}
