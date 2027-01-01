//! A sim overlay endpoint: the L3 CONTROL plane without a data plane.
//!
//! The daemon's receive loop makes the admission decision (`on_l3_announce`:
//! verify the announce, ask the access engine whether the peer is a member,
//! then `add_peer`). This endpoint carries out only what the loop decided and
//! writes it down, so a run can read, per node, which peers hold an admitted
//! route. There is no TUN, no netstack and no packet: a route here is the
//! decision to install one.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use filament_overlay::{Announce, Identity};
use filament_transport::net::Transport;

use crate::mesh::{MeshListener, MeshStream, MeshTunnel};

/// One admitted peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimRoute {
    pub who: String,
    pub device_key: Option<[u8; 32]>,
}

pub struct SimMesh {
    identity: Identity,
    seq: AtomicU64,
    last_seq: Mutex<HashMap<[u8; 32], u64>>,
    /// Link id -> the admitted peer.
    routes: Mutex<BTreeMap<String, SimRoute>>,
    /// Overlay address -> the link its host route rides.
    hosts: Mutex<HashMap<IpAddr, String>>,
}

impl SimMesh {
    pub fn new(identity: Identity) -> Arc<Self> {
        Arc::new(Self {
            identity,
            seq: AtomicU64::new(1),
            last_seq: Mutex::new(HashMap::new()),
            routes: Mutex::new(BTreeMap::new()),
            hosts: Mutex::new(HashMap::new()),
        })
    }

    /// The device keys this node holds a route for, sorted.
    pub fn route_keys(&self) -> Vec<[u8; 32]> {
        let g = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<[u8; 32]> = g.values().filter_map(|r| r.device_key).collect();
        v.sort();
        v.dedup();
        v
    }
}

/// Every node's endpoint, by node name. A restart replaces the entry.
#[derive(Clone, Default)]
pub struct SimMeshes(pub Arc<Mutex<BTreeMap<String, Arc<SimMesh>>>>);

impl SimMeshes {
    pub fn get(&self, node: &str) -> Option<Arc<SimMesh>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).get(node).cloned()
    }

    pub fn set(&self, node: &str, m: Arc<SimMesh>) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(node.to_string(), m);
    }
}

#[async_trait]
impl MeshTunnel for SimMesh {
    fn my_addr(&self) -> Option<Ipv6Addr> {
        Some(self.identity.addr())
    }
    fn my_addr_v4(&self) -> Option<Ipv4Addr> {
        Some(self.identity.addr_v4())
    }
    fn is_userspace(&self) -> bool {
        true
    }
    fn identity_addrs(&self) -> Option<(Ipv6Addr, Ipv4Addr)> {
        Some((self.identity.addr(), self.identity.addr_v4()))
    }
    async fn names_insert(&self, _pid: &str, _name: &str, _v6: Ipv6Addr, _v4: Option<Ipv4Addr>) {}
    async fn refresh_names(&self) {}
    fn make_announce(&self, cb: &[u8]) -> Option<Announce> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        Some(self.identity.announce(seq, cb))
    }
    async fn rename_peer(&self, pid: &str, name: &str) -> bool {
        let mut g = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        match g.get_mut(pid) {
            Some(r) => {
                r.who = name.to_string();
                true
            }
            None => false,
        }
    }
    async fn peers_with_transport(&self) -> Vec<(String, IpAddr, Arc<dyn Transport>)> {
        Vec::new()
    }
    async fn reconcile_routes(&self) {}
    async fn remove_by_pid(&self, pid: &str) {
        self.routes.lock().unwrap_or_else(|e| e.into_inner()).remove(pid);
    }
    async fn end_link_pump(&self, _pid: &str) {}
    // The simulator's mesh keeps no pump of its own.
    fn pumping(&self, _pid: &str, _t: &Arc<dyn Transport>) -> bool {
        true
    }
    async fn accept_seq(&self, pubkey: &[u8; 32], seq: u64) -> bool {
        let mut g = self.last_seq.lock().unwrap_or_else(|e| e.into_inner());
        match g.get(pubkey) {
            Some(&last) if seq <= last => false,
            _ => {
                g.insert(*pubkey, seq);
                true
            }
        }
    }
    async fn reopen_seq(&self, pubkey: &[u8; 32], seq: u64) {
        let mut g = self.last_seq.lock().unwrap_or_else(|e| e.into_inner());
        if g.get(pubkey) == Some(&seq) {
            g.insert(*pubkey, seq.saturating_sub(1));
        }
    }
    async fn seq_is_fresh(&self, pubkey: &[u8; 32], seq: u64) -> bool {
        let g = self.last_seq.lock().unwrap_or_else(|e| e.into_inner());
        !matches!(g.get(pubkey), Some(&last) if seq <= last)
    }
    async fn route_host(&self, pid: &str, v6: IpAddr, _t: Arc<dyn Transport>) {
        self.hosts.lock().unwrap_or_else(|e| e.into_inner()).insert(v6, pid.to_string());
    }
    async fn attach_peer(
        &self,
        pid: &str,
        who: &str,
        _v6: IpAddr,
        _v4: Option<Ipv4Addr>,
        device_key: Option<[u8; 32]>,
        _t: Arc<dyn Transport>,
    ) {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid.to_string(), SimRoute { who: who.to_string(), device_key });
    }
    async fn set_peer_subnets(&self, _pid: &str, _t: &Arc<dyn Transport>, _cidrs: &[String]) {}
    async fn peer_overlay_of(&self, _pid: &str) -> Option<IpAddr> {
        None
    }
    async fn addr_of(&self, _name: &str) -> Option<Ipv6Addr> {
        None
    }
    async fn dial(&self, _dst: Ipv6Addr, _port: u16) -> Result<Box<dyn MeshStream>, String> {
        Err("the sim overlay has no data plane".to_string())
    }
    async fn bind(&self, _port: u16) -> Result<Box<dyn MeshListener>, String> {
        Err("the sim overlay has no data plane".to_string())
    }
    async fn bind_on(&self, _addr: IpAddr, _port: u16) -> Result<Box<dyn MeshListener>, String> {
        Err("the sim overlay has no data plane".to_string())
    }
    async fn is_verified_peer(&self, _addr: IpAddr) -> bool {
        false
    }
    // The sim overlay has no data plane, so no verified peer: nothing to feed.
    fn note_link_verdicts(&self, _verdicts: Vec<(String, crate::link_manager::liveness::Liveness)>) {}
}
