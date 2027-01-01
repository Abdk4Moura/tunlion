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
    /// Who holds each v4 overlay address (`v4_owner`): a peer's v4 source
    /// counts as its own only while its key holds it.
    v4: super::v4_owner::Held,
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

/// The source addresses a peer's packets may carry: its addresses, less a
/// v4 overlay address that another key holds or shares
/// ([`super::v4_owner::Held::may_send_from`]). A key that derives another
/// device's v4 address cannot send as that device. Pure.
fn sources(peer: &Peer, held: &super::v4_owner::Held) -> Vec<IpAddr> {
    peer.addrs
        .iter()
        .copied()
        .filter(|a| match a {
            IpAddr::V4(v4) if filament_overlay::prefix_contains_v4(v4) => held.may_send_from(*v4, peer.device_key.as_ref()),
            _ => true,
        })
        .collect()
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

/// The gate's answer for one inbound packet.
#[derive(Debug, PartialEq, Eq)]
pub enum Inbound {
    Deliver,
    Drop,
    /// Dropped, and this reset goes back to the sender on the same link.
    Reset(Vec<u8>),
}

pub struct Gate {
    epoch: Instant,
    state: Mutex<State>,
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
            state: Mutex::new(State {
                peers: HashMap::new(),
                host: HostAccess::default(),
                own: Own { addrs: overlay, overlays, relayed: Vec::new(), served: Vec::new() },
                subnets: Vec::new(),
                view: None,
                cache: HashMap::new(),
                ct: Conntrack::default(),
                drops: HashMap::new(),
                rx: HashMap::new(),
                no_route: 0,
                relayed_gen: None,
                lockdown_gen: None,
                v4: Default::default(),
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

    /// Who holds each v4 overlay address now. Returns what it replaced.
    pub fn set_v4(&self, held: super::v4_owner::Held) -> super::v4_owner::Held {
        let mut st = self.lock();
        if st.v4 == held {
            return held;
        }
        let before = std::mem::replace(&mut st.v4, held);
        Self::invalidate(&mut st);
        before
    }

    /// Capture TCP `port` on the overlay addresses for the daemon's own
    /// stack: THE one registry of captured ports (ssh's 22, the named
    /// services' 80/443). Its server decides every connection and refuses in
    /// words; the filter lets a peer's own packets reach it
    /// ([`Own::daemon_served`]). False when `port` was already captured.
    pub fn capture(&self, port: u16) -> bool {
        let mut st = self.lock();
        if st.own.served.contains(&port) {
            return false;
        }
        st.own.served.push(port);
        Self::invalidate(&mut st);
        true
    }

    /// Does this packet go to the daemon's own stack rather than the host?
    /// The rule the filter passes it by ([`Own::serves_packet`]).
    pub fn served_packet(&self, pkt: &[u8]) -> bool {
        let Ok(p) = packet::parse(pkt) else { return false };
        self.lock().own.serves_packet(&p)
    }

    /// The device key, and this device's name for it, of the peer whose
    /// overlay address is `addr`: who a connection from `addr` that passed
    /// this gate came from (the filter admits a peer's packets only from the
    /// addresses it may send from: its v6, derived from its key, and a v4
    /// overlay address its key holds). `None` for an address no peer with a
    /// proven key may send from.
    pub fn device_at(&self, addr: IpAddr) -> Option<([u8; 32], String)> {
        let st = self.lock();
        // The addresses a peer may send from (`sources`): a v4 overlay
        // address only for the key that holds it ([`super::v4_owner`]).
        let mut peers = st
            .peers
            .values()
            .filter(|p| sources(p, &st.v4).contains(&addr))
            .filter_map(|p| Some((p.device_key?, p.name.clone())));
        let first = peers.next()?;
        // Two links of one device share its addresses; two different keys
        // claiming one address is no answer.
        peers.all(|(k, _)| k == first.0).then_some(first)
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
        matches!(self.inbound_answer(pid, pkt), Inbound::Deliver)
    }

    /// What to do with this packet from `pid`: deliver it, drop it, or drop
    /// it and answer the sender with a reset.
    pub fn inbound_answer(&self, pid: &str, pkt: &[u8]) -> Inbound {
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
                // Lockdown closes the daemon's own servers too. A segment
                // carrying a SYN (whatever headers it hides behind) never
                // reaches them: a plain SYN is answered with a reset (the
                // client says "connection refused", never a hang), any other
                // is dropped. Only a flow this peer opened before lockdown
                // still reaches its server, which ends it in words.
                Some(peer) if locked && st.own.serves_packet(&p) && peer.addrs.contains(&p.src) => {
                    let opened_before = p
                        .inbound_flow()
                        .is_some_and(|f| st.admitted.contains_key(&(flow_owner(&st.peers, pid), f)));
                    if packet::carries_syn(pkt) {
                        match packet::reset_for_syn(pkt) {
                            Some(rst) => {
                                st.drops.entry(pid.to_string()).or_insert([0; Drop::ALL.len()])[Drop::Port.index()] += 1;
                                return Inbound::Reset(rst);
                            }
                            None => Err(Drop::Port),
                        }
                    } else if opened_before {
                        Ok(())
                    } else {
                        Err(Drop::Port)
                    }
                }
                // The daemon's own server (ssh on the overlay) refuses a locked
                // device's logins itself, in words, and ends its sessions; its
                // packets are not dropped here, or the refusal could not reach
                // the client and ssh would hang.
                Some(_) if locked && !st.own.serves_packet(&p) && refused_in_lockdown(&st.admitted, &flow_owner(&st.peers, pid), &p) => {
                    // A flow the peer opened before lockdown (our replies keep
                    // it in `ct`, which would pass it below), a later fragment
                    // of one, or a ping the peer starts.
                    Err(Drop::Port)
                }
                Some(peer) => {
                    let peer_addrs = sources(peer, &st.v4);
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
            Ok(()) => Inbound::Deliver,
            Err(d) => {
                st.drops.entry(pid.to_string()).or_insert([0; Drop::ALL.len()])[d.index()] += 1;
                Inbound::Drop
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
        // Each key whose v4 overlay address another key holds, by key.
        let name_of = |k: &[u8; 32]| st.peers.values().find(|p| p.device_key == Some(*k)).map(|p| p.name.clone());
        let withheld: Vec<serde_json::Value> = st
            .v4
            .withheld()
            .iter()
            .map(|(addr, k, by)| {
                serde_json::json!({
                    "addr": addr.to_string(),
                    "key": hex::encode(k),
                    "device": name_of(k),
                    "held_by": by.map(hex::encode),
                    "held_by_device": by.as_ref().and_then(name_of),
                })
            })
            .collect();
        serde_json::json!({ "drops": drops, "flows": st.ct.len(), "rx": rx, "no_route": st.no_route, "v4_withheld": withheld })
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
            self.here(OObject::Publish { service: "web".into(), port, at: None });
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

    /// The built-in ssh server owns TCP 22 on the overlay address: a peer's
    /// own packets reach it on an explicit-only (owner) device too, where the
    /// port rule drops them, because the server asks the shell decision for
    /// every login and answers in words. Nothing else changes: other ports,
    /// other sources and the LAN address are decided as before.
    #[test]
    fn a_captured_port_is_reached_on_an_owner_device_and_its_server_decides() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
        let g = m.gate(Some(true), mem);
        assert!(!g.inbound("pid1", &syn(22)), "no server here: 22 is any port");
        assert!(g.capture(22));
        assert!(g.inbound("pid1", &syn(22)), "the server decides the login");
        assert!(!g.inbound("pid1", &syn(23)), "only the served port");
        assert!(!g.inbound("pid1", &build::tcp(a(PEER4), 40000, a("192.168.1.9"), 22)), "the LAN address keeps the host's own 22");
        assert!(!g.inbound("pid1", &build::tcp(a("198.18.0.99"), 40000, a(ME4), 22)), "only from the peer's own overlay address");
        // who a connection that passed came from: the key behind the address
        assert_eq!(g.device_at(a(PEER4)), Some((mem, "laptop".to_string())));
        assert_eq!(g.device_at(a("198.18.0.99")), None);
        // a stranger reaches the server too, which refuses it in words
        let (_, stranger) = gen_kp();
        let g = m.gate(Some(true), stranger);
        assert!(g.capture(22));
        assert!(g.inbound("pid1", &syn(22)));
    }

    /// Who a connection from a v4 overlay address came from is the key that
    /// holds that address ([`super::v4_owner`]), never another key that
    /// derives the same one; an address two keys claim and neither holds
    /// names nobody.
    #[test]
    fn a_v4_overlay_address_names_only_the_key_that_holds_it() {
        let m = Mesh::new();
        let (_, ka) = gen_kp();
        let (_, kb) = gen_kp();
        let g = m.gate(None, ka);
        g.peer_up("pid2", "imposter", vec![a(PEER4)], Some(kb));
        assert_eq!(g.device_at(a(PEER4)), None, "two keys, nobody holding: no answer");
        let v4: Ipv4Addr = PEER4.parse().unwrap();
        let claim = |key, first| super::super::v4_owner::Claim { key, rank: super::super::v4_owner::Rank::Enrolled, first: Some(first) };
        g.set_v4(super::super::v4_owner::decide(&[(v4, claim(ka, 1)), (v4, claim(kb, 2))]));
        assert_eq!(g.device_at(a(PEER4)), Some((ka, "laptop".to_string())));
        g.set_v4(super::super::v4_owner::decide(&[(v4, claim(kb, 1)), (v4, claim(ka, 2))]));
        assert_eq!(g.device_at(a(PEER4)), Some((kb, "imposter".to_string())));
        // v6 is the key's own, whatever v4 does.
        assert_eq!(g.device_at(a("fdf1:1af7:c30d::7")).map(|d| d.0), Some(ka));
    }

    /// Under lockdown a new connection to a captured port is answered with
    /// a reset at once (no hang, and no server parses it); a flow opened
    /// before it still reaches its server, which ends it in words; every
    /// other port is dropped as before.
    #[test]
    fn lockdown_resets_new_connections_to_a_captured_port() {
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
        let g = m.gate(Some(false), mem);
        assert!(g.capture(22));
        assert!(g.inbound("pid1", &syn(22)));
        crate::access_gate::set_lockdown(true);
        // A new connection is reset at once, never handed to the server.
        let Inbound::Reset(rst) = g.inbound_answer("pid1", &build::tcp(a(PEER4), 40001, a(ME4), 22)) else {
            panic!("a SYN under lockdown is answered with a reset")
        };
        let back = packet::parse(&rst).unwrap();
        assert_eq!((back.src, back.dst), (a(ME4), a(PEER4)));
        // The flow opened before lockdown still reaches its server (which
        // ends it in words): its next segment is not a SYN.
        let mut ack = syn(22);
        ack[20 + 13] = 0x10;
        assert_eq!(g.inbound_answer("pid1", &ack), Inbound::Deliver);
        // A segment of no flow opened before lockdown is dropped, and a SYN
        // hidden behind an extension header never reaches the server.
        let mut stray = build::tcp(a(PEER4), 40009, a(ME4), 22);
        stray[20 + 13] = 0x10;
        assert_eq!(g.inbound_answer("pid1", &stray), Inbound::Drop);
        // This device's v6 overlay address too.
        let host = HostAccess {
            self_key: Some(m.me),
            store: Some(Arc::new(m.store.clone())),
            local: LocalState { last_heard: 2000, explicit_only: Some(false), ..Default::default() },
            now_utc: 2500,
        };
        g.refresh(host, (vec![a(ME4), a("fdf1:1af7:c30d::2")], vec![]), &[a(ME4), a("fdf1:1af7:c30d::2")]);
        let v6 = build::tcp(a("fdf1:1af7:c30d::7"), 40010, a("fdf1:1af7:c30d::2"), 22);
        for next in [0u8, 60, 44] {
            let mut hidden = v6[..40].to_vec();
            hidden[6] = next;
            hidden[4..6].copy_from_slice(&((v6.len() - 40 + 8) as u16).to_be_bytes());
            let mut ext = vec![6u8, 0, 1, 4, 0, 0, 0, 0];
            if next == 44 {
                ext = vec![6u8, 0, 0, 0, 0, 0, 0, 7];
            }
            hidden.extend_from_slice(&ext);
            hidden.extend_from_slice(&v6[40..]);
            assert!(matches!(g.inbound_answer("pid1", &hidden), Inbound::Reset(_)), "a SYN behind header {next}");
        }
        // Another port keeps lockdown's plain drop.
        assert_eq!(g.inbound_answer("pid1", &syn(8080)), Inbound::Drop);
        crate::access_gate::set_lockdown(false);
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

    /// A device admitted here only for a while (a pair with an end) claims
    /// its v4 address only while that lasts. When the pair ends, a shared
    /// address is the owner device's alone again (it answers `A`), the
    /// status line goes, and the ledger forgets the key: a key that is no
    /// longer admitted neither keeps a claim nor holds a ledger slot.
    #[test]
    fn an_ended_admission_stops_claiming_a_v4_address_and_leaves_the_ledger() {
        use super::super::v4_owner::Ledger;
        let mut m = Mesh::new();
        let mut seen = std::collections::HashMap::new();
        let (dev, guest) = (0u64..)
            .find_map(|i| {
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&i.to_le_bytes());
                k[31] = 0x77;
                seen.insert(filament_overlay::addr_v4_from_pubkey(&k), k).map(|j| (j, k))
            })
            .unwrap();
        m.owner(OObject::Enrol { device: dev, until: None, name: None });
        m.here(OObject::Pair { subject: guest, until: Some(3000), introduced_by: None });
        let host = |now_utc| HostAccess {
            self_key: Some(m.me),
            store: Some(Arc::new(m.store.clone())),
            local: LocalState { last_heard: 2000, ..Default::default() },
            now_utc,
        };
        let dir = tempfile::tempdir().unwrap();
        let ledger = std::sync::Mutex::new(Ledger::load_blocking(Some(dir.path().join("v4-held.json"))));
        ledger.lock().unwrap().saw_blocking(&guest);
        ledger.lock().unwrap().saw_blocking(&dev);
        let v4 = filament_overlay::addr_v4_from_pubkey(&dev);
        let v6 = filament_overlay::addr_from_pubkey(&dev);
        let held = super::super::held_now_blocking(&ledger, Some(m.me), &host(2900));
        assert!(held.holds(v4, &dev), "the owner device outranks the guest");
        assert!(!held.answers_a(v4, v6), "shared while the guest is admitted");
        assert_eq!(held.withheld().len(), 1);
        assert!(ledger.lock().unwrap().first(&guest).is_some());
        let held = super::super::held_now_blocking(&ledger, Some(m.me), &host(3100));
        assert!(held.answers_a(v4, v6), "the ended guest claims nothing: the owner device answers A");
        assert!(held.withheld().is_empty(), "no status line for an ended guest");
        assert_eq!(ledger.lock().unwrap().first(&guest), None, "the ended guest left the ledger");
        let reread = Ledger::load_blocking(Some(dir.path().join("v4-held.json")));
        assert_eq!(reread.first(&guest), None, "and the file says so");
        assert!(reread.first(&dev).is_some());
    }

    /// A link whose key derives a v4 address another key holds cannot send
    /// from it: a flow it opens from that address is refused at the source
    /// source once the holder is known, and counted so.
    #[test]
    fn a_key_sharing_another_devices_v4_cannot_send_as_it() {
        use super::super::v4_owner::{decide, Claim, Rank};
        let mut m = Mesh::new();
        let (_, mem) = gen_kp();
        m.owner(OObject::Enrol { device: mem, until: None, name: None });
        let g = m.gate(Some(false), mem);
        assert!(g.inbound("pid1", &syn(22)), "nobody else claims it yet");
        let IpAddr::V4(p4) = a(PEER4) else { unreachable!() };
        g.set_v4(decide(&[
            (p4, Claim { key: [9; 32], rank: Rank::Enrolled, first: Some(0) }),
            (p4, Claim { key: mem, rank: Rank::Outside, first: Some(1) }),
        ]));
        assert!(!g.inbound("pid1", &build::tcp(a(PEER4), 40001, a(ME4), 22)), "another key holds it");
        assert_eq!(g.report()["drops"]["laptop"]["source"], 1);
        assert_eq!(g.report()["v4_withheld"][0]["device"], "laptop");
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
            .insert(&sign_d(&me_kp, me_dev, Object::Publish { service: "jellyfin".into(), port: 8096, at: None }), &v)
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
}
