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
    fn name(&self, client: &ClientKey) -> String {
        self.0.gate.client_name(client)
    }
    fn assigned(&self, client: &ClientKey) -> IpAddr {
        IpAddr::V6(filament_overlay::addr_from_pubkey(client))
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.gate.changes()
    }
    async fn attach(&self, pid: &str, client: &ClientKey, name: &str, assigned: IpAddr, link: Arc<dyn Transport>) {
        self.0.attach_client(pid, name, *client, assigned, link).await;
    }
    async fn detach(&self, pid: &str) {
        self.0.remove_by_pid(pid).await;
    }
}
