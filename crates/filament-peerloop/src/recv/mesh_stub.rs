//! The reduced-profile shape of the overlay endpoint.
//!
//! When `mesh` is off the loop has no overlay (`l3 = None`). The few arms that
//! inspect it must still type-check, so this trait mirrors only the routing
//! methods those arms call. There is no TUN, no route and no overlay package in
//! this profile; every method here would be unreachable because the value is
//! always `None`.

use filament_transport::net::Transport;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[async_trait::async_trait]
pub trait MeshTunnel: Send + Sync + 'static {
    fn my_addr(&self) -> Option<Ipv6Addr>;
    fn my_addr_v4(&self) -> Option<Ipv4Addr>;
    fn is_userspace(&self) -> bool;
    fn check_overlay(&self) {}
    fn note_link_verdicts(&self, _verdicts: Vec<(String, filament_proto::link_liveness::Liveness)>) {}
    fn identity_addrs(&self) -> Option<(Ipv6Addr, Ipv4Addr)>;
    async fn names_insert(&self, _pid: &str, _name: &str, _v6: Ipv6Addr, _v4: Option<Ipv4Addr>) {}
    async fn refresh_names(&self) {}
    async fn rename_peer(&self, _pid: &str, _name: &str) -> bool {
        false
    }
    async fn peers_with_transport(&self) -> Vec<(String, IpAddr, Arc<dyn Transport>)> {
        Vec::new()
    }
    async fn reconcile_routes(&self) {}
    async fn remove_by_pid(&self, _pid: &str) {}
    async fn end_link_pump(&self, _pid: &str) {}
    fn pumping(&self, _pid: &str, _t: &Arc<dyn Transport>) -> bool {
        true
    }
    async fn accept_seq(&self, _pubkey: &[u8; 32], _seq: u64) -> bool {
        false
    }
    async fn seq_is_fresh(&self, _pubkey: &[u8; 32], _seq: u64) -> bool {
        false
    }
    async fn attach_peer(
        &self,
        _pid: &str,
        _who: &str,
        _v6: IpAddr,
        _v4: Option<Ipv4Addr>,
        _device_key: Option<[u8; 32]>,
        _t: Arc<dyn Transport>,
    ) {
    }
    async fn route_host(&self, _pid: &str, _v6: IpAddr, _v4: Option<Ipv4Addr>, _t: Arc<dyn Transport>) {}
    async fn set_peer_subnets(&self, _pid: &str, _t: &Arc<dyn Transport>, _cidrs: &[String]) {}
    fn access_report(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    fn datagram_report(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    async fn refresh_access(&self) {}
    async fn peer_overlay_of(&self, _pid: &str) -> Option<IpAddr> {
        None
    }
}
