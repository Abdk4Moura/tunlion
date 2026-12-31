//! The daemon's side of the CONNECT-IP server: the access answer from the gate's engine view, and
//! the client attached to the L3 plane as one more peer. Nothing is decided here.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use filament_transport::net::Transport;
use tokio::sync::watch;
use tunlion_access::Prefix;

use super::server::{ClientKey, Host};
use crate::l3::L3;

pub struct L3Host(pub Arc<L3>);

#[async_trait]
impl Host for L3Host {
    fn reach(&self, client: &ClientKey) -> Option<Vec<Prefix>> {
        self.0.gate.client_reach(client)
    }
    fn own_addr(&self) -> IpAddr {
        self.0.my_addr().map(IpAddr::V6).unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED))
    }
    fn assigned(&self, client: &ClientKey) -> IpAddr {
        IpAddr::V6(filament_overlay::addr_from_pubkey(client))
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.gate.changes()
    }
    async fn attach(&self, pid: &str, client: &ClientKey, assigned: IpAddr, link: Arc<dyn Transport>) {
        let name = format!("client-{}", client[..4].iter().map(|b| format!("{b:02x}")).collect::<String>());
        self.0.attach_peer(pid, &name, assigned, None, Some(*client), link).await;
    }
    async fn detach(&self, pid: &str) {
        self.0.remove_by_pid(pid).await;
    }
}
