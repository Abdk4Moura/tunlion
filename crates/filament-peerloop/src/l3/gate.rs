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
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tunlion_access::filter::{self, Conntrack, Drop, Own};
use tunlion_access::{
    packet, Ask, Engine, Grant, GrantVerb, Grantee, Interfaces, Local, Object, Ports, Prefix, Signer, Target,
    World, FOREVER,
};

use crate::access_store::{self, LocalState};
pub use crate::conn::PeerRelation;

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
    /// Pre-migration inputs (used only when `store` is `None`, until Step 4
    /// `tl setup` migrates existing hosts and deletes them).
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
    device_key: Option<[u8; 32]>,
}

/// The engine's inputs, rebuilt whenever a peer or a host fact changes.
struct View {
    self_id: String,
    store_backed: bool,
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
    fn build(st: &State, now_mono: i64) -> View {
        if let Some(store) = &st.host.store {
            let Some(self_key) = st.host.self_key else {
                // Present store with unreadable local key fails closed rather
                // than falling back to legacy host inputs.
                return View {
                    self_id: String::new(),
                    store_backed: true,
                    objects: Vec::new(),
                    world: World {
                        own_mesh: String::new(),
                        owner_devices: Default::default(),
                        held_on: Default::default(),
                        device_groups: Default::default(),
                        listening: Default::default(),
                        interfaces: Default::default(),
                        overlays: st.own.overlays.clone(),
                        window: 0,
                    },
                    local: BTreeMap::new(),
                    now: 0,
                };
            };
            let self_id = access_store::device_id(&self_key);
            let now = access_store::effective_now(
                st.host.now_utc,
                store,
                Some(&self_key),
                &st.host.local,
            );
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
            if now == 0 {
                // Neither RTC nor trusted store floor is available: keep
                // outsiders fail-closed without mixing uptime and UTC epochs.
                if let Some(local) = b.local.get_mut(&self_id) {
                    local.last_heard = -(b.world.window.saturating_add(1));
                }
            }
            return View {
                self_id,
                store_backed: true,
                objects: b.objects,
                world: b.world,
                local: b.local,
                now: now.min(i64::MAX as u64) as i64,
            };
        }
        Self::build_legacy(st, now_mono)
    }

    fn build_legacy(st: &State, now: i64) -> View {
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
            objects.push(Object::Publish {
                device: ME.into(),
                service: service.clone(),
                name: service.clone(),
                port: *port,
                until: FOREVER,
                at: 0,
                signer: me.clone(),
            });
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
        View { self_id: ME.to_string(), store_backed: false, objects, world, local, now }
    }

    fn decide(&self, pid: &str, peer_key: Option<[u8; 32]>, key: Key) -> bool {
        let subject = if self.store_backed {
            let Some(dk) = peer_key else {
                return false;
            };
            access_store::device_id(&dk)
        } else {
            pid.to_string()
        };
        let e = Engine::new(&self.objects, &self.local, &self.world, self.now);
        match key {
            Key::Port(p) => e.port_allowed(&self.self_id, &subject, p).0,
            Key::Route(a) => e.decide(&self.self_id, &subject, &Ask::Route(a)).0,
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

    pub fn peer_up(
        &self,
        pid: &str,
        name: &str,
        addrs: Vec<IpAddr>,
        relation: PeerRelation,
        device_key: Option<[u8; 32]>,
    ) {
        let mut st = self.lock();
        st.peers.insert(
            pid.to_string(),
            Peer { name: crate::mesh::sanitize_host(name), addrs, relation, device_key },
        );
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
                    let peer_addrs = peer.addrs.clone();
                    let peer_key = peer.device_key;
                    if st.view.is_none() {
                        st.view = Some(View::build(st, now as i64));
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
                            .or_insert_with(|| view.decide(pid, peer_key, k))
                    };
                    let v = filter::check(
                        &pid.to_string(),
                        &peer_addrs,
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
        g.peer_up("pid1", "laptop", vec![a(PEER4), a("fdf1:1af7:c30d::7")], relation, None);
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
            .insert(&sign_d(&me_kp, me_dev, Object::Publish { service: "jellyfin".into(), name: "jellyfin".into(), port: 8096, until: None, at: 0 }), &v)
            .unwrap();
        store
            .insert(
                &sign_d(
                    &me_kp,
                    me_dev,
                    Object::Grant(Grant {
                        from: Grantee::Group("ci".into()),
                        verb: GrantVerb::Connect,
                        target: Target::Service(me_dev, "jellyfin".into()),
                        until: None,
                    }),
                ),
                &v,
            )
            .unwrap();
        store
            .insert(&sign_d(&me_kp, me_dev, Object::Pair { subject: out_dev, until: None, introduced_by: None }), &v)
            .unwrap();
        store
            .insert(
                &sign_d(
                    &me_kp,
                    me_dev,
                    Object::Grant(Grant {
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

        let g = Gate::new(vec![a(ME4)]);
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
        g.peer_up("mem", "member", vec![a(PEER4)], PeerRelation::Member, Some(mem_dev));
        g.peer_up("ci", "runner", vec![a("198.18.0.8")], PeerRelation::KeyJoined, Some(ci_dev));
        g.peer_up("out", "guest", vec![a("198.18.0.9")], PeerRelation::Paired, Some(out_dev));
        g.peer_up("nokey", "nokey", vec![a("198.18.0.10")], PeerRelation::Paired, None);

        // Owner-enrolled member reaches LAN port 22 and granted route 10.66.0.5.
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 22)));
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a("10.66.0.5"), 80)));
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a("192.168.1.255"), 80)));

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

        // A rename (a later publish of the same service ID) keeps its grants;
        // a later publish that has ended ends the share at the packet level.
        let pub_at = |name: &str, until: Option<u64>, at: u64| {
            sign_d(&me_kp, me_dev, Object::Publish { service: "jellyfin".into(), name: name.into(), port: 8096, until, at })
        };
        store.insert(&pub_at("media", None, 10), &v).unwrap();
        g.refresh(HostAccess { store: Some(Arc::new(store.clone())), ..host.clone() }, ifaces.clone(), &[a(ME4)]);
        assert!(g.inbound("out", &build::tcp(a("198.18.0.9"), 40000, a(ME4), 8096)), "a renamed share keeps its grant");
        assert!(g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a(ME4), 8096)));
        store.insert(&pub_at("media", Some(2400), 20), &v).unwrap();
        g.refresh(HostAccess { store: Some(Arc::new(store.clone())), ..host.clone() }, ifaces.clone(), &[a(ME4)]);
        assert!(!g.inbound("out", &build::tcp(a("198.18.0.9"), 40000, a(ME4), 8096)), "an ended share is refused");
        assert!(!g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a(ME4), 8096)), "an ended share is refused");

        // When a store is present without self_key, build a fail-closed empty view.
        let g_nokey = Gate::new(vec![a(ME4)]);
        g_nokey.refresh(
            HostAccess {
                self_key: None,
                store: Some(Arc::new(store)),
                in_fleet: true,
                exposed: [(8096, None)].into_iter().collect(),
                ..Default::default()
            },
            ifaces,
            &[a(ME4)],
        );
        g_nokey.peer_up("mem", "member", vec![a(PEER4)], PeerRelation::Member, Some(mem_dev));
        assert!(
            !g_nokey.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 8096)),
            "present store without self_key must fail closed, never fall back to legacy"
        );
    }

    /// A temporary mesh ends: the key-joined peer (whose membership rests on
    /// the mesh) is refused, while an outsider this device paired and granted
    /// itself keeps its access (device layer). Real signatures through the store.
    #[test]
    fn store_backed_gate_ends_the_mesh_layer_with_a_temporary_mesh() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tunlion_objects::{
            authkey_seed, owner_fingerprint, redeem_bytes, CredKind, Credential, Grant, GrantVerb, Grantee, KeyId,
            Object, PublicKey, Signed, Store, Target,
        };
        use tunlion_owner_proof::phrase::RecoveryPhrase;
        use tunlion_owner_proof::OwnerVerifier;

        fn gen_kp() -> (Ed25519KeyPair, [u8; 32]) {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            (kp, pk)
        }
        let phrase = RecoveryPhrase::generate().unwrap();
        let sign_p = |obj: Object| {
            let sk = phrase.signing_key();
            Signed::sign(obj, sk.public_key(), |m| sk.sign(m).to_vec()).encode()
        };
        let (me_kp, me_dev) = gen_kp();
        let sign_d = |obj: Object| Signed::sign(obj, PublicKey::ed25519(me_dev), |m| me_kp.sign(m).as_ref().to_vec()).encode();
        let (_ci_kp, ci_dev) = gen_kp();
        let (_out_kp, out_dev) = gen_kp();
        let v = OwnerVerifier::tunlion();
        let mut store = Store::new(owner_fingerprint(&phrase.signing_key().public_key()));
        let cred = Credential {
            kind: CredKind::Phrase,
            key: phrase.signing_key().public_key(),
            label: "paper".into(),
            held_on: None,
        };
        let key_id: KeyId = [5u8; 8];
        let ak_kp = Ed25519KeyPair::from_seed_unchecked(&authkey_seed(&key_id, &[6u8; 16])).unwrap();
        let ak_pub: [u8; 32] = ak_kp.public_key().as_ref().try_into().unwrap();
        let proof: [u8; 64] = ak_kp.sign(&redeem_bytes(&key_id, &ci_dev, 1, 1000)).as_ref().try_into().unwrap();
        let grant = |from: Grantee| {
            Object::Grant(Grant {
                from,
                verb: GrantVerb::Connect,
                target: Target::Service(me_dev, "web".into()),
                until: None,
            })
        };
        for raw in [
            sign_p(Object::Genesis { cred }),
            sign_p(Object::Mesh { window: 3600, until: Some(2000) }),
            sign_p(Object::Enrol { device: me_dev, until: None }),
            sign_p(Object::AuthKey {
                key_id,
                public: ak_pub,
                groups: vec!["ci".into()],
                uses: None,
                expires: 100_000,
                ephemeral: false,
            }),
            sign_d(Object::Redeem { key_id, device: ci_dev, nonce: 1, at: 1000, proof }),
            sign_d(Object::Publish { service: "web".into(), name: "web".into(), port: 8080, until: None, at: 0 }),
            sign_d(grant(Grantee::Group("ci".into()))),
            sign_d(Object::Pair { subject: out_dev, until: None, introduced_by: None }),
            sign_d(grant(Grantee::Device(out_dev))),
        ] {
            store.insert(&raw, &v).unwrap();
        }
        let g = Gate::new(vec![a(ME4)]);
        let ifaces = (vec![a(ME4)], vec![]);
        let at = |now| HostAccess {
            self_key: Some(me_dev),
            store: Some(Arc::new(store.clone())),
            local: LocalState { last_heard: 1500, ..Default::default() },
            now_utc: now,
            ..Default::default()
        };
        g.refresh(at(1500), ifaces.clone(), &[a(ME4)]);
        g.peer_up("ci", "runner", vec![a("198.18.0.8")], PeerRelation::KeyJoined, Some(ci_dev));
        g.peer_up("out", "guest", vec![a("198.18.0.9")], PeerRelation::Paired, Some(out_dev));
        let ci = || build::tcp(a("198.18.0.8"), 40000, a(ME4), 8080);
        let out = || build::tcp(a("198.18.0.9"), 40000, a(ME4), 8080);
        // control: while the mesh lives, both reach the service
        assert!(g.inbound("ci", &ci()), "the key-joined peer while the mesh lives");
        assert!(g.inbound("out", &out()), "the paired outsider while the mesh lives");
        g.refresh(at(2500), ifaces, &[a(ME4)]);
        assert!(!g.inbound("ci", &ci()), "the mesh ended: the key-joined peer is refused");
        assert!(g.inbound("out", &out()), "the mesh ended: the device's own pair and grant stand");
    }
}
