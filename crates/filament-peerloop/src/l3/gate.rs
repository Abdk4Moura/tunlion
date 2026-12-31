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
use tunlion_access::packet::Flow;
use tunlion_access::{packet, Ask, Engine, Interfaces, Local, Object, Ports, Prefix, World};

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

/// Who a datagram came from, for the inbound counters: the peer's device key
/// when its link has proved one, else the link itself until it does. Never a
/// name: a name changes when a hello verifies a link after its birth (an
/// upgraded link went by the fleet placeholder, then by its session id, while
/// its counters said "another device"). The counters of a link move to its
/// key when the key becomes known (`Gate::peer_up`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum RxKey {
    Device([u8; 32]),
    Link(String),
}

impl RxKey {
    /// The one rule: by `pid`'s device key when the gate holds one.
    fn of(peers: &HashMap<String, Peer>, pid: &str) -> RxKey {
        match peers.get(pid).and_then(|p| p.device_key) {
            Some(k) => RxKey::Device(k),
            None => RxKey::Link(pid.to_string()),
        }
    }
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

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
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
    /// Keyed by [`flow_owner`]: the peer DEVICE, not the link a packet used.
    ct: Conntrack<String>,
    drops: HashMap<String, [u64; Drop::ALL.len()]>,
    /// Per link: datagrams that arrived, and how many were written to the TUN.
    /// What arrived and was not written is in `drops`; nothing is silent.
    /// Datagrams received from and delivered for each peer, by WHO sent them
    /// (`RxKey`): its device key once known, never a name.
    rx: HashMap<RxKey, (u64, u64)>,
    /// Packets read from the TUN that no route carries.
    no_route: u64,
    /// The `access_gate::relayed_generation` that `own.relayed` was read at.
    relayed_gen: Option<u64>,
    /// The `access_gate::lockdown_generation` the view was built at.
    lockdown_gen: Option<u64>,
    /// Flows a peer opened to us (admitted by a decision, not as the return of
    /// a flow we opened), with when they were last seen. Our replies put them
    /// in `ct` too, so under lockdown they are refused here first: lockdown
    /// ends a flow that was established before it.
    admitted: HashMap<(String, Flow), Admit>,
}

/// A flow a peer opened: when it was last seen and the question the engine
/// answered when it was admitted. A flow stays admitted only while that
/// question still has the same answer (see [`revoked`]).
#[derive(Clone, Copy)]
struct Admit {
    seen: u64,
    ask: Option<Key>,
}

/// Whose flow a packet on link `pid` is: the peer device's (its proven key)
/// when the gate knows it, else the link's own.
///
/// Two devices can hold two live links at once (after a daemon restart: the
/// local-network link and the direct one), and each side routes over the link
/// whose announce it took, so a request can leave on one link and its reply
/// come back on the other. Keyed by link, the reply was not the return of a
/// flow this device opened and was refused at the port (`drops.port`), so
/// a>b stayed dead while both links were up (mesh-matrix fleet_mixed, step 10
/// restart a). Both links proved the same device key, so they are the same
/// peer for the flow; a link with no proven key keeps its own flows.
fn flow_owner(peers: &HashMap<String, Peer>, pid: &str) -> String {
    match peers.get(pid).and_then(|p| p.device_key) {
        Some(k) => format!("device:{}", hex::encode(k)),
        None => pid.to_string(),
    }
}

pub struct Gate {
    epoch: Instant,
    state: Mutex<State>,
    /// Counts `refresh`es: the facts a decision rests on may have changed (CONNECT-IP sessions ask again).
    changed: tokio::sync::watch::Sender<u64>,
}

/// What lockdown refuses before the filter: a packet of a flow the peer
/// opened, a non-first fragment between the same two addresses as one, and an
/// echo request (a ping the peer starts; the filter otherwise lets it through).
fn refused_in_lockdown(admitted: &HashMap<(String, Flow), Admit>, pid: &str, p: &packet::Packet) -> bool {
    match p.body {
        packet::Body::Echo { request: true, .. } => true,
        packet::Body::Fragment => {
            admitted.keys().any(|(peer, f)| peer == pid && f.remote == p.src && f.local == p.dst)
        }
        _ => p.inbound_flow().is_some_and(|f| admitted.contains_key(&(pid.to_string(), f))),
    }
}

/// What the engine says now about a flow the peer opened earlier: the
/// question it was admitted under is asked again (`ask`, the same decision a
/// new flow gets), and a refusal ends the flow, a later fragment of it too.
/// Conntrack alone would carry it on, since our replies keep it tracked, so a
/// revoked or expired rule or a removed device would not end an open flow.
/// Returns the drop reason when the flow is refused.
fn revoked(
    admitted: &HashMap<(String, Flow), Admit>,
    owner: &str,
    p: &packet::Packet,
    now: u64,
    mut ask: impl FnMut(Key) -> bool,
) -> Option<Drop> {
    let mut refused = |a: &Admit| match a.ask {
        Some(k) if !ask(k) => Some(match k {
            Key::Route(_) => Drop::Route,
            Key::Port(_) | Key::LoopbackPort(_) => Drop::Port,
        }),
        _ => None,
    };
    match p.body {
        packet::Body::Fragment => admitted
            .iter()
            .filter(|((o, f), a)| {
                o == owner && f.remote == p.src && f.local == p.dst && now.saturating_sub(a.seen) <= filter::TCP_IDLE
            })
            .find_map(|(_, a)| refused(a)),
        _ => p.inbound_flow().and_then(|f| admitted.get(&(owner.to_string(), f))).and_then(|a| refused(a)),
    }
}

/// Keep `admitted` under `cap`: drop the idle flows, then the oldest. A flow
/// that leaves it leaves conntrack too, or our replies would keep passing it
/// as one of ours after lockdown.
fn make_room(admitted: &mut HashMap<(String, Flow), Admit>, ct: &mut Conntrack<String>, now: u64, cap: usize) {
    if admitted.len() < cap {
        return;
    }
    let idle: Vec<(String, Flow)> =
        admitted.iter().filter(|(_, t)| now.saturating_sub(t.seen) > filter::TCP_IDLE).map(|(k, _)| k.clone()).collect();
    for k in idle {
        admitted.remove(&k);
        ct.forget(&k.0, &k.1);
    }
    while admitted.len() >= cap {
        let Some(oldest) = admitted.iter().min_by_key(|(_, t)| t.seen).map(|(k, _)| k.clone()) else { break };
        admitted.remove(&oldest);
        ct.forget(&oldest.0, &oldest.1);
    }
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
                names: Default::default(),
                group_names: Default::default(),
                listening: Default::default(),
                interfaces: Default::default(),
                overlays: st.own.overlays.clone(),
                seen: BTreeMap::new(),
                me: None,
                departure_window: 0,
                first_sight: BTreeMap::new(),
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
        crate::access_gate::apply_lockdown(&mut b.local, &self_id);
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
        let e = access_store::engine_from_parts(&self.objects, &self.local, &self.world, self.now);
        match key {
            Key::Port(p) => e.port_allowed(&self.self_id, &subject, p).0,
            Key::LoopbackPort(p) => e.decide(&self.self_id, &subject, &Ask::Connect(tunlion_access::Service::Loopback(p))).0,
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
            changed: tokio::sync::watch::channel(0).0,
            state: Mutex::new(State {
                peers: HashMap::new(),
                host: HostAccess::default(),
                own: Own { addrs: overlay, overlays, relayed: Vec::new() },
                subnets: Vec::new(),
                view: None,
                cache: HashMap::new(),
                ct: Conntrack::default(),
                drops: HashMap::new(),
                rx: HashMap::new(),
                no_route: 0,
                relayed_gen: None,
                lockdown_gen: None,
                admitted: HashMap::new(),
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
        device_key: Option<[u8; 32]>,
    ) {
        let mut st = self.lock();
        st.peers.insert(pid.to_string(), Peer { name: crate::mesh::sanitize_host(name), addrs, device_key });
        // The link's key is known now: what it counted before moves to it.
        if let Some(k) = device_key {
            if let Some((got, wrote)) = st.rx.remove(&RxKey::Link(pid.to_string())) {
                let e = st.rx.entry(RxKey::Device(k)).or_default();
                e.0 += got;
                e.1 += wrote;
            }
        }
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
        self.changed.send_modify(|n| *n += 1);
    }

    /// The name the owner enrolled this client under, or its key's first bytes when the store has none.
    #[cfg(feature = "connect-ip")]
    pub fn client_name(&self, key: &[u8; 32]) -> String {
        let st = self.lock();
        st.host
            .store
            .as_ref()
            .and_then(|s| access_store::client_name(s, key))
            .unwrap_or_else(|| key[..4].iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Told on every `refresh`.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// The engine's answer for a CONNECT-IP client key: `None` unless it is an enrolled client of this
    /// mesh, else the prefixes this device serves it (`connect_ip::view::reachable`). Fails closed
    /// like every gate decision: no store, no answer.
    #[cfg(feature = "connect-ip")]
    pub fn client_reach(&self, key: &[u8; 32]) -> Option<Vec<Prefix>> {
        let mut guard = self.lock();
        let st = &mut *guard;
        if st.view.is_none() {
            st.view = Some(View::build(st));
        }
        let v = st.view.as_ref()?;
        if v.self_id.is_empty() {
            return None;
        }
        let client = access_store::device_id(key);
        let e = access_store::engine_from_parts(&v.objects, &v.local, &v.world, v.now);
        e.client_live(&client).then(|| super::connect_ip::view::reachable(&e, &v.self_id, &client))
    }

    /// Record a packet we are sending through `pid`.
    pub fn outbound(&self, pid: &str, pkt: &[u8]) {
        let Ok(p) = packet::parse(pkt) else { return };
        let now = self.secs();
        let mut st = self.lock();
        let owner = flow_owner(&st.peers, pid);
        st.ct.outbound(&owner, &p, now);
    }

    /// A datagram arrived on `pid`'s link.
    pub fn received(&self, pid: &str) {
        let mut st = self.lock();
        let k = RxKey::of(&st.peers, pid);
        st.rx.entry(k).or_default().0 += 1;
    }

    /// A datagram from `pid` was written to the TUN.
    pub fn delivered(&self, pid: &str) {
        let mut st = self.lock();
        let k = RxKey::of(&st.peers, pid);
        st.rx.entry(k).or_default().1 += 1;
    }

    /// A packet read from the TUN had no route.
    pub fn unrouted(&self) {
        self.lock().no_route += 1;
    }

    /// May this packet from `pid` be written to the TUN?
    pub fn inbound(&self, pid: &str, pkt: &[u8]) -> bool {
        let now = self.secs();
        let mut guard = self.lock();
        let st = &mut *guard;
        // The relayed ports change the question, never a cached answer: the
        // cache is keyed by the question.
        let gen = crate::access_gate::relayed_generation();
        if st.relayed_gen != Some(gen) {
            st.own.relayed = crate::access_gate::relayed_ports();
            st.relayed_gen = Some(gen);
        }
        // Lockdown changes the answer for every port and route: drop the view
        // and every cached answer, so a flow opened before it is refused at its
        // next packet. Flows this device opened stay tracked (outbound).
        let lgen = crate::access_gate::lockdown_generation();
        let locked = crate::access_gate::lockdown();
        if st.lockdown_gen != Some(lgen) {
            st.view = None;
            st.cache.clear();
            st.lockdown_gen = Some(lgen);
        }
        let verdict = match packet::parse(pkt) {
            Err(_) => Err(Drop::Malformed),
            Ok(p) => match st.peers.get(pid) {
                None => Err(Drop::Source),
                Some(_) if locked && refused_in_lockdown(&st.admitted, &flow_owner(&st.peers, pid), &p) => {
                    // A flow the peer opened before lockdown (our replies keep
                    // it in `ct`, which would pass it below), a later fragment
                    // of one, or a ping the peer starts.
                    Err(Drop::Port)
                }
                Some(peer) => {
                    let peer_addrs = peer.addrs.clone();
                    let peer_key = peer.device_key;
                    let owner = flow_owner(&st.peers, pid);
                    if st.view.is_none() {
                        st.view = Some(View::build(st));
                    }
                    let view = st.view.as_ref().expect("built above");
                    if st.cache.len() > CACHE_MAX {
                        st.cache.clear();
                    }
                    let cache = RefCell::new(std::mem::take(&mut st.cache));
                    let asked = std::cell::Cell::new(None);
                    let ask = |k: Key| {
                        asked.set(Some(k));
                        *cache
                            .borrow_mut()
                            .entry((pid.to_string(), k))
                            .or_insert_with(|| view.decide(peer_key, k))
                    };
                    // A flow the peer opened is asked again at every packet
                    // (the answers are cached until the facts change), so a
                    // revoked or expired rule or a removed device ends it.
                    let v = match revoked(&st.admitted, &owner, &p, now, &ask) {
                        Some(d) => Err(d),
                        None => {
                            asked.set(None);
                            filter::check(
                                &owner,
                                &peer_addrs,
                                &p,
                                &st.ct,
                                &st.own,
                                now,
                                |port, localhost| ask(if localhost { Key::LoopbackPort(port) } else { Key::Port(port) }),
                                |a| ask(Key::Route(a)),
                            )
                        }
                    };
                    st.cache = cache.into_inner();
                    // Remember a flow the peer opened, and keep it fresh while
                    // it lives. Ours (the return of a flow we opened) is not one.
                    if v.is_ok() {
                        if let Some(f) = p.inbound_flow() {
                            let key = (owner.clone(), f);
                            if st.admitted.contains_key(&key) || !st.ct.tracked(&key.0, &f, now) {
                                if !st.admitted.contains_key(&key) {
                                    make_room(&mut st.admitted, &mut st.ct, now, filter::MAX_FLOWS);
                                }
                                let ask = st.admitted.get(&key).and_then(|a| a.ask).or(asked.get());
                                st.admitted.insert(key, Admit { seen: now, ask });
                            }
                        }
                    }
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
        // Keyed by the sender's device key (hex), `link:<pid>` until its link
        // proves one; the name is for display only and decides nothing.
        let mut rx = serde_json::Map::new();
        for (who, (got, wrote)) in &st.rx {
            let (key, name) = match who {
                RxKey::Device(k) => (
                    hex::encode(k),
                    st.peers.values().find(|p| p.device_key == Some(*k)).map(|p| p.name.clone()),
                ),
                RxKey::Link(pid) => (format!("link:{pid}"), st.peers.get(pid).map(|p| p.name.clone())),
            };
            rx.insert(key, serde_json::json!({ "received": got, "delivered": wrote, "name": name }));
        }
        serde_json::json!({ "drops": drops, "flows": st.ct.len(), "rx": rx, "no_route": st.no_route })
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
            m.owner(OObject::Enrol { device: me, until: None, name: None });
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
            self.here(OObject::Grant(OGrant { accounts: None,
                intro: Some(intro),
                from: to,
                verb: OVerb::Connect,
                target: OTarget::Service(self.me, "web".into()),
                until: None,
            }));
        }
        fn route(&mut self, cidr: &str, len: u8) {
            let prefix = ObjPrefix::new(cidr.parse().unwrap(), len).unwrap();
            self.here(OObject::Grant(OGrant { accounts: None,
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
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
        assert!(m.gate(Some(false), mem).inbound("pid1", &syn(22)));
        assert!(!m.gate(Some(true), mem).inbound("pid1", &syn(22)), "explicit-only takes the LAN rule away");
        let (_, stranger) = gen_kp();
        assert!(!m.gate(Some(false), stranger).inbound("pid1", &syn(22)), "an unknown key reaches nothing");
    }

    /// Lockdown refuses the overlay at the next packet, a flow opened before
    /// it included, and turning it off restores what the grants allow. The
    /// flag is per test thread here (access_gate), so this test owns it.
    #[test]
    fn lockdown_refuses_the_overlay_at_the_next_packet() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
        m.route("10.0.0.0", 8);
        let g = m.gate(Some(false), mem);
        let routed = build::tcp(a(PEER4), 40000, a("10.1.2.3"), 443);
        assert!(g.inbound("pid1", &syn(22)), "the LAN rule allows it before lockdown");
        assert!(g.inbound("pid1", &routed), "the route grant allows it before lockdown");
        crate::access_gate::set_lockdown(true);
        let refused = !g.inbound("pid1", &syn(22)) && !g.inbound("pid1", &routed);
        crate::access_gate::set_lockdown(false);
        assert!(refused, "lockdown refuses ports and routes at once");
        assert!(g.inbound("pid1", &syn(22)), "lockdown off: the rules apply again");
    }

    /// The reviewer's case: an ESTABLISHED inbound flow (our replies put it in
    /// conntrack) dies under lockdown, while a flow this device opened keeps
    /// its replies.
    #[test]
    fn lockdown_ends_an_established_inbound_flow_but_not_ours() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
        let g = m.gate(Some(false), mem);
        // The peer connects to our port 22, and we answer: established.
        assert!(g.inbound("pid1", &syn(22)));
        g.outbound("pid1", &build::tcp(a(ME4), 22, a(PEER4), 40000));
        let data = build::tcp(a(PEER4), 40000, a(ME4), 22);
        assert!(g.inbound("pid1", &data), "the established flow passes before lockdown");
        // We open a flow to the peer's port 8080; its replies come back.
        g.outbound("pid1", &build::tcp(a(ME4), 50000, a(PEER4), 8080));
        let reply = build::tcp(a(PEER4), 8080, a(ME4), 50000);
        assert!(g.inbound("pid1", &reply));
        crate::access_gate::set_lockdown(true);
        let established = g.inbound("pid1", &data);
        let ours = g.inbound("pid1", &reply);
        crate::access_gate::set_lockdown(false);
        assert!(!established, "lockdown ends a flow the peer opened, though our replies track it");
        assert!(ours, "a flow this device opened keeps its replies under lockdown");
        assert!(g.inbound("pid1", &data), "lockdown off: the rules apply again");
    }

    /// Re-read the host facts of `m` into `g`, as the periodic refresh does.
    fn refreshed(g: &Gate, m: &Mesh, explicit_only: Option<bool>, now_utc: u64) {
        let host = HostAccess {
            self_key: Some(m.me),
            store: Some(Arc::new(m.store.clone())),
            local: LocalState { last_heard: 2000, explicit_only, ..Default::default() },
            now_utc,
        };
        g.refresh(host, (vec![a(ME4), a("192.168.1.9"), a("127.0.0.1")], vec!["192.168.1.0/24".parse().unwrap()]), &[a(ME4)]);
    }

    /// Open a flow from the peer to our port 8080 and answer it, so conntrack
    /// carries it as an established flow. Returns a later packet of the flow.
    fn open_web_flow(g: &Gate) -> Vec<u8> {
        assert!(g.inbound("pid1", &syn(8080)), "the grant admits the new flow");
        g.outbound("pid1", &build::tcp(a(ME4), 8080, a(PEER4), 40000));
        let data = build::tcp(a(PEER4), 40000, a(ME4), 8080);
        assert!(g.inbound("pid1", &data), "the established flow passes");
        data
    }

    /// A rule revoked while a flow is open ends the flow at its next packet;
    /// a flow this device opened keeps its replies.
    #[test]
    fn revoking_a_rule_ends_a_flow_that_is_already_open() {
        let mut m = Mesh::new();
        let (_, out) = gen_kp();
        let pair = m.here(OObject::Pair { subject: out, until: None, introduced_by: None });
        m.publish(8080);
        let grant = m.here(OObject::Grant(OGrant {
            accounts: None,
            intro: Some(pair),
            from: OGrantee::Device(out),
            verb: OVerb::Connect,
            target: OTarget::Service(m.me, "web".into()),
            until: None,
        }));
        let g = m.gate(None, out);
        let data = open_web_flow(&g);
        g.outbound("pid1", &build::tcp(a(ME4), 50000, a(PEER4), 9090));
        let reply = build::tcp(a(PEER4), 9090, a(ME4), 50000);
        m.here(OObject::Revoke { grant });
        refreshed(&g, &m, None, 2500);
        assert!(!g.inbound("pid1", &data), "the revoked rule no longer carries the open flow");
        assert!(!g.inbound("pid1", &syn(8080)), "and admits no new one");
        assert!(g.inbound("pid1", &reply), "a flow this device opened keeps its replies");
    }

    /// A rule whose end time passes while a flow is open ends the flow.
    #[test]
    fn a_rule_that_expires_ends_a_flow_that_is_already_open() {
        let mut m = Mesh::new();
        let (_, out) = gen_kp();
        let pair = m.here(OObject::Pair { subject: out, until: None, introduced_by: None });
        m.publish(8080);
        m.here(OObject::Grant(OGrant {
            accounts: None,
            intro: Some(pair),
            from: OGrantee::Device(out),
            verb: OVerb::Connect,
            target: OTarget::Service(m.me, "web".into()),
            until: Some(3000),
        }));
        let g = m.gate(None, out);
        let data = open_web_flow(&g);
        refreshed(&g, &m, None, 2900);
        assert!(g.inbound("pid1", &data), "before its end time the flow passes");
        refreshed(&g, &m, None, 3100);
        assert!(!g.inbound("pid1", &data), "after its end time the flow is cut");
    }

    /// Removing the device ends its open flows, a route flow included.
    #[test]
    fn removing_a_device_ends_its_open_flows() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
        m.route("10.66.0.0", 16);
        let g = m.gate(Some(false), mem);
        let routed = build::tcp(a(PEER4), 40001, a("10.66.0.5"), 80);
        assert!(g.inbound("pid1", &syn(22)));
        assert!(g.inbound("pid1", &routed));
        g.outbound("pid1", &build::tcp(a(ME4), 22, a(PEER4), 40000));
        g.outbound("pid1", &build::tcp(a("10.66.0.5"), 80, a(PEER4), 40001));
        let data = build::tcp(a(PEER4), 40000, a(ME4), 22);
        assert!(g.inbound("pid1", &data) && g.inbound("pid1", &routed));
        m.owner(OObject::Remove { device: mem });
        refreshed(&g, &m, Some(false), 2500);
        assert!(!g.inbound("pid1", &data), "the removed device's port flow is cut");
        assert!(!g.inbound("pid1", &routed), "and its route flow");
    }

    /// Under lockdown a ping the peer starts is refused, and so is a later
    /// fragment between the same addresses as a flow the peer opened; a
    /// fragment of anything else is left to the filter.
    #[test]
    fn lockdown_refuses_a_peer_ping_and_fragments_of_its_flows() {
        let flow = packet::parse(&build::tcp(a(PEER4), 40001, a(ME4), 22)).unwrap().inbound_flow().unwrap();
        let mut admitted = HashMap::new();
        admitted.insert(("pid1".to_string(), flow), Admit { seen: 0, ask: None });
        let ping = packet::Packet { src: a(PEER4), dst: a(ME4), body: packet::Body::Echo { id: 1, request: true } };
        let frag = packet::Packet { src: a(PEER4), dst: a(ME4), body: packet::Body::Fragment };
        let other = packet::Packet { src: a(PEER4), dst: a("192.168.1.9"), body: packet::Body::Fragment };
        assert!(refused_in_lockdown(&admitted, "pid1", &ping));
        assert!(refused_in_lockdown(&admitted, "pid1", &frag));
        assert!(!refused_in_lockdown(&admitted, "pid1", &other));
        assert!(!refused_in_lockdown(&HashMap::new(), "pid1", &frag));
    }

    /// A later fragment of a flow whose rule is gone is refused with it; a
    /// fragment between other addresses is left to the filter.
    #[test]
    fn a_fragment_of_a_flow_whose_rule_is_gone_is_refused() {
        let flow = packet::parse(&build::tcp(a(PEER4), 40001, a(ME4), 22)).unwrap().inbound_flow().unwrap();
        let mut admitted = HashMap::new();
        admitted.insert(("pid1".to_string(), flow), Admit { seen: 0, ask: Some(Key::Port(22)) });
        let frag = packet::Packet { src: a(PEER4), dst: a(ME4), body: packet::Body::Fragment };
        let other = packet::Packet { src: a(PEER4), dst: a("192.168.1.9"), body: packet::Body::Fragment };
        assert_eq!(revoked(&admitted, "pid1", &frag, 1, |_| false), Some(Drop::Port));
        assert_eq!(revoked(&admitted, "pid1", &frag, 1, |_| true), None, "while the rule stands");
        assert_eq!(revoked(&admitted, "pid1", &other, 1, |_| false), None);
        assert_eq!(revoked(&admitted, "pid1", &frag, 10_000, |_| false), None, "an idle flow does not hold fragments");
    }

    /// A flow evicted from the admitted set leaves conntrack too: lockdown
    /// cannot miss it because the set was full.
    #[test]
    fn an_evicted_admitted_flow_leaves_conntrack_too() {
        let mut admitted = HashMap::new();
        let mut ct: Conntrack<String> = Conntrack::default();
        let flow = |p: u16| packet::parse(&build::tcp(a(PEER4), p, a(ME4), 22)).unwrap().inbound_flow().unwrap();
        for (i, port) in [40001u16, 40002].into_iter().enumerate() {
            admitted.insert(("pid1".to_string(), flow(port)), Admit { seen: i as u64, ask: None });
            ct.outbound(&"pid1".to_string(), &packet::parse(&build::tcp(a(ME4), 22, a(PEER4), port)).unwrap(), i as u64);
        }
        assert!(ct.tracked(&"pid1".to_string(), &flow(40001), 2));
        make_room(&mut admitted, &mut ct, 2, 2);
        assert!(!admitted.contains_key(&("pid1".to_string(), flow(40001))), "the oldest left the set");
        assert!(!ct.tracked(&"pid1".to_string(), &flow(40001), 2), "and conntrack with it");
        assert!(ct.tracked(&"pid1".to_string(), &flow(40002), 2), "the newer one stays tracked");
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
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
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
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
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

    /// Two live links to one device (after a restart: the local-network link
    /// and the direct one) and each side routing over a different one: the
    /// reply to a flow this device opened comes back on the OTHER link of the
    /// same device, and passes. A link of another device, or one that proved
    /// no key, does not inherit the flow (mesh-matrix fleet_mixed step 10).
    #[test]
    fn a_reply_on_another_link_of_the_same_device_is_the_return_of_our_flow() {
        let mut m = Mesh::new();
        let (_, out) = gen_kp();
        let (_, stranger) = gen_kp();
        let pair = m.here(OObject::Pair { subject: out, until: None, introduced_by: None });
        m.publish(8080);
        m.connect(OGrantee::Device(out), pair);
        let g = m.gate(None, out);
        g.peer_up("pid2", "laptop", vec![a(PEER4), a("fdf1:1af7:c30d::7")], Some(out));
        g.peer_up("other", "desk", vec![a(PEER4)], Some(stranger));
        g.peer_up("unproven", "lan", vec![a(PEER4)], None);
        g.outbound("pid1", &build::tcp(a(ME4), 50000, a(PEER4), 9001));
        let reply = build::tcp(a(PEER4), 9001, a(ME4), 50000);
        assert!(g.inbound("pid2", &reply), "the reply on the device's other link");
        assert!(g.inbound("pid1", &reply), "and on the link the request left on");
        assert!(!g.inbound("other", &reply), "another device's link is not that flow");
        assert!(!g.inbound("unproven", &reply), "a link with no proven key is not either");
    }

    /// No access store: the overlay builds no rules of its own. A peer that
    /// proved a key (a fleet member under the old rules) is dropped on 22,
    /// on a route, and anywhere else that needs a decision.
    /// A datagram that reaches the daemon is counted when it arrives and again
    /// when it is written to the TUN, and one that is not written is a drop
    /// with a reason: what a device received and never delivered is visible in
    /// `status --json`, never silent.
    /// The owner's own Linux peer, met by an upgrade adopted with the fleet
    /// binding (macOS helper acceptance, run 52107586693): the adoption named
    /// the link with the binding, so its overlay entry was the placeholder and
    /// the Mac counted the owner's traffic as `rx["fleet--unverified"]`, which
    /// the gate read as another device's. Named the one way
    /// (`conn::peer_name_of_binding`), a fleet-bound link has no name of its
    /// own until its hello verifies: its entry, and its counters, go by its key.
    #[test]
    fn a_fleet_bound_links_traffic_is_counted_under_its_key_never_the_placeholder() {
        use crate::shell_gate::link_fixture::link;
        let (_, me) = gen_kp();
        let (_, owner_peer) = gen_kp();
        let mut l = link(std::sync::Arc::new(crate::host::NoHost), None, None);
        l.verified_name = None;
        l.expected_secret = Some((crate::limits::FLEET_LINK_NAME.to_string(), "rv".to_string()));
        // What the adoption does with the binding it was dialled by.
        crate::identity::name_paired_link(&mut l, crate::limits::FLEET_LINK_NAME, "rv", None);
        assert_eq!(l.verified_name, None, "the fleet binding names no device");
        let name = crate::mesh::l3_peer_name(l.verified_name.as_deref(), &owner_peer);
        let g = Gate::new(vec![a(ME4)]);
        let host = HostAccess { self_key: Some(me), store: None, local: LocalState::default(), now_utc: 2500 };
        g.refresh(host, (vec![a(ME4)], vec![]), &[a(ME4)]);
        g.peer_up("owner-peer", &name, vec![a(PEER4)], Some(owner_peer));
        g.received("owner-peer");
        let rx = g.report()["rx"].clone();
        assert!(rx.get(crate::mesh::sanitize_host(crate::limits::FLEET_LINK_NAME).as_str()).is_none(), "{rx}");
        assert_eq!(rx[hex::encode(owner_peer).as_str()]["received"], 1, "{rx}");
    }

    /// A link verified after its birth (macOS helper acceptance, run
    /// 52115280731): its traffic arrived before its hello named it, and the
    /// counters were keyed by whatever name it had when counted (first the
    /// fleet placeholder, then its key name), so the owner's own device was
    /// counted as "others". Counted by who sent it: the link's counters move
    /// to its device key when the key becomes known, and a later name changes
    /// only what is shown.
    #[test]
    fn a_link_verified_after_birth_is_counted_under_its_device_key() {
        let (_, me) = gen_kp();
        let (_, owner_peer) = gen_kp();
        let g = Gate::new(vec![a(ME4)]);
        let host = HostAccess { self_key: Some(me), store: None, local: LocalState::default(), now_utc: 2500 };
        g.refresh(host, (vec![a(ME4)], vec![]), &[a(ME4)]);
        // Born unproven: no key, a session id for a name.
        g.peer_up("sid-up", "sid-up", vec![a(PEER4)], None);
        g.received("sid-up");
        g.delivered("sid-up");
        // The hello verifies it: its key and its name arrive.
        g.peer_up("sid-up", "3294f0c7932881189207", vec![a(PEER4)], Some(owner_peer));
        g.received("sid-up");
        g.delivered("sid-up");
        g.rename("sid-up", "ci-linux-owner");
        g.received("sid-up");
        let rx = g.report()["rx"].clone();
        let k = hex::encode(owner_peer);
        assert_eq!(rx.as_object().unwrap().len(), 1, "one sender, one entry: {rx}");
        assert_eq!(rx[k.as_str()]["received"], 3, "{rx}");
        assert_eq!(rx[k.as_str()]["delivered"], 2, "{rx}");
        assert_eq!(rx[k.as_str()]["name"], "ci-linux-owner", "{rx}");
    }

    #[test]
    fn what_arrives_is_counted_and_what_is_not_written_has_a_reason() {
        let (_, mem) = gen_kp();
        let (_, me) = gen_kp();
        let g = Gate::new(vec![a(ME4)]);
        let host = HostAccess { self_key: Some(me), store: None, local: LocalState::default(), now_utc: 2500 };
        g.refresh(host, (vec![a(ME4)], vec![]), &[a(ME4)]);
        g.peer_up("mem", "member", vec![a(PEER4)], Some(mem));
        let ping = build::echo(a(PEER4), a(ME4), 7, true);
        g.received("mem");
        assert!(g.inbound("mem", &ping));
        g.delivered("mem");
        g.received("mem");
        assert!(!g.inbound("mem", &syn(22)));
        g.unrouted();
        let r = g.report();
        let k = hex::encode(mem);
        assert_eq!(r["rx"][k.as_str()]["received"], 2);
        assert_eq!(r["rx"][k.as_str()]["delivered"], 1);
        assert_eq!(r["rx"][k.as_str()]["name"], "member", "the name is shown, and keys nothing");
        assert_eq!(r["drops"]["member"]["port"], 1, "the one not delivered says why");
        assert_eq!(r["no_route"], 1);
    }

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
        store.insert(&sign_p(&phrase, Object::Enrol { device: me_dev, until: None, name: None }), &v).unwrap();
        store.insert(&sign_p(&phrase, Object::Enrol { device: mem_dev, until: None, name: None }), &v).unwrap();

        // Publish 8096 and grant connect to ci group and outsider.
        store
            .insert(&sign_d(&me_kp, me_dev, Object::Publish { service: "jellyfin".into(), port: 8096 }), &v)
            .unwrap();
        store
            .insert(
                &sign_d(
                    &me_kp,
                    me_dev,
                    Object::Grant(Grant { accounts: None,
                        intro: None,
                        from: Grantee::Group(tunlion_objects::test_group("ci")),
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
                    Object::Grant(Grant { accounts: None,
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
                    Object::Grant(Grant { accounts: None,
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
                        groups: vec![tunlion_objects::test_group("ci")],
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
        g.peer_up("mem", "member", vec![a(PEER4)], Some(mem_dev));
        g.peer_up("ci", "runner", vec![a("198.18.0.8")], Some(ci_dev));
        g.peer_up("out", "guest", vec![a("198.18.0.9")], Some(out_dev));
        g.peer_up("nokey", "nokey", vec![a("198.18.0.10")], None);

        // Owner-enrolled member reaches LAN port 22 and granted route 10.66.0.5.
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a(ME4), 22)));
        assert!(g.inbound("mem", &build::tcp(a(PEER4), 40000, a("10.66.0.5"), 80)));
        assert!(!g.inbound("mem", &build::tcp(a(PEER4), 40000, a("192.168.1.255"), 80)));

        // Key-joined peer reaches granted 8096, denied port 22, and reaches
        // the route granted to everyone while it is a live member.
        assert!(g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a(ME4), 8096)));
        assert!(!g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a(ME4), 22)));
        assert!(g.inbound("ci", &build::tcp(a("198.18.0.8"), 40000, a("10.66.0.5"), 80)));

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

    /// The production chain with a REAL signed store: the gate's own answer for a CONNECT-IP client
    /// (`client_reach`, what is advertised) and its per-packet answer (`inbound`) are asked of the
    /// same store and must agree. The fixtures of `server.rs` use a fake host, so only this covers
    /// the engine, the view and the gate together.
    #[cfg(feature = "connect-ip")]
    mod client_chain {
        use super::*;

        const CLIENT: [u8; 32] = [0x77; 32];

        fn client_v6() -> IpAddr {
            IpAddr::V6(filament_overlay::addr_from_pubkey(&CLIENT))
        }

        /// A mesh whose phrase enrolled the router `me` and the client, and a rank-1 owner key.
        fn mesh(client_until: Option<u64>) -> (Mesh, Ed25519KeyPair) {
            let mut m = Mesh::new();
            m.owner(OObject::ClientEnrol { key: CLIENT, until: client_until, name: "laptop".into() });
            let (kp, pk) = gen_kp();
            let cred = Credential { kind: CredKind::Device, key: PublicKey::ed25519(pk), label: "file".into(), held_on: Some(m.me) };
            m.owner(OObject::CredAdd { cred });
            (m, kp)
        }

        fn route_grant(m: &Mesh, cidr: &str, len: u8) -> OObject {
            OObject::Grant(OGrant {
                accounts: None,
                intro: None,
                from: OGrantee::Device(CLIENT),
                verb: OVerb::Route(ObjPrefix::new(cidr.parse().unwrap(), len).unwrap()),
                target: OTarget::Device(m.me),
                until: None,
            })
        }

        /// A route grant signed by the rank-1 owner key `kp`.
        fn by_rank1(m: &mut Mesh, kp: &Ed25519KeyPair, obj: OObject) {
            let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
            let signed = Signed::sign(obj, PublicKey::ed25519(pk), |b| kp.sign(b).as_ref().to_vec());
            m.store.insert(&signed.encode(), &OwnerVerifier::tunlion()).unwrap();
        }

        fn gate(m: &Mesh) -> Gate {
            let g = m.gate(None, CLIENT);
            g.peer_up("c", "laptop", vec![client_v6()], Some(CLIENT));
            g
        }

        /// What the client is told it may reach covers `dst`, and the gate lets a packet to it in.
        fn answers(g: &Gate, dst: &str, len: u8) -> (bool, bool) {
            let d = a(dst);
            let told = g.client_reach(&CLIENT).unwrap_or_default().iter().any(|p| p.len <= len && p.contains(d));
            (told, g.inbound("c", &build::echo(client_v6(), d, 1, true)))
        }

        /// An exit to a client takes an owner key of rank 2 or more. A rank-1 key and the router's own
        /// signature open nothing, in the advertisement and per packet alike (review F1).
        #[test]
        fn an_exit_to_a_client_needs_rank_two_in_the_advertisement_and_per_packet() {
            let dst = "2001:4860:4860::8888";
            let (mut m, kp) = mesh(None);
            let exit = route_grant(&m, "::", 0);
            by_rank1(&mut m, &kp, exit);
            assert_eq!(answers(&gate(&m), dst, 128), (false, false), "a rank-1 key opens no exit");
            let (mut m, _) = mesh(None);
            let own = route_grant(&m, "::", 0);
            m.here(own.clone());
            assert_eq!(answers(&gate(&m), dst, 128), (false, false), "the router's own signature opens no exit");
            let (mut m, _) = mesh(None);
            let exit = route_grant(&m, "::", 0);
            m.owner(exit);
            assert_eq!(answers(&gate(&m), dst, 128), (true, true), "the phrase opens it");
        }

        /// A rank-1 key still opens an ordinary prefix, and a packet to it goes through the real gate.
        #[test]
        fn a_rank_one_key_opens_an_ordinary_route_and_a_routed_packet_passes() {
            let (mut m, kp) = mesh(None);
            let r = route_grant(&m, "2001:db8:9::", 64);
            by_rank1(&mut m, &kp, r);
            let g = gate(&m);
            assert_eq!(answers(&g, "2001:db8:9::5", 128), (true, true));
            assert_eq!(answers(&g, "2001:db8:a::5", 128), (false, false), "nothing else");
        }

        /// A client whose enrolment has ended is not a client: nothing is advertised and no session
        /// should be accepted or kept (review F2).
        #[test]
        fn an_expired_client_has_no_reach_at_all() {
            let (m, _) = mesh(Some(10));
            assert_eq!(gate(&m).client_reach(&CLIENT), None);
            let (m, _) = mesh(Some(9999));
            assert_eq!(gate(&m).client_reach(&CLIENT), Some(Vec::new()), "a live one with no grant has an empty reach");
        }
    }
}

#[cfg(all(test, feature = "connect-ip"))]
mod client_reach_tests {
    use super::*;

    /// With no access store the gate has no objects, so no key is a client and none reaches anything.
    #[test]
    fn a_gate_with_no_store_knows_no_client() {
        let gate = Gate::new(Vec::new());
        assert_eq!(gate.client_reach(&[7; 32]), None);
    }

    /// A refresh tells every CONNECT-IP session to ask the engine again.
    #[test]
    fn a_refresh_is_announced_to_sessions() {
        let gate = Gate::new(Vec::new());
        let rx = gate.changes();
        gate.refresh(HostAccess::default(), (Vec::new(), Vec::new()), &[]);
        assert!(rx.has_changed().unwrap());
    }
}
