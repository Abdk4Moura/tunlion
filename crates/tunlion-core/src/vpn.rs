//! The Android VPN's plan: what the platform VpnService carries.
//!
//! The core decides addresses, routes, DNS and exit-node selection here so the
//! Kotlin app only renders and applies this plan. The default route set is the
//! mesh only; selecting an exit node adds `0.0.0.0/0` and `::/0` through
//! `filament_peerloop::l3::exit_route`.

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::{Core, CoreError};
use filament_peerloop::dns;
use filament_peerloop::recv::store::{DeviceStore, OverlayKey};

/// One address or route on the VPN interface, already split for Android's
/// `VpnService.Builder.addAddress(InetAddress, prefixLength)`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VpnPrefix {
    pub address: String,
    pub prefix: u8,
}

/// What the platform VPN service should put on its interface.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VpnPlan {
    /// This device's overlay addresses assigned to the interface (`/128`, `/32`).
    pub addresses: Vec<VpnPrefix>,
    /// Network routes that enter the tunnel: the mesh prefixes, plus the two
    /// default routes while an exit node is selected.
    pub routes: Vec<VpnPrefix>,
    /// The tunlion resolver on the overlay (`RESPONDER_V6`).
    pub dns_server: String,
    /// Bare-name search domains (`b.<mesh>`), from the current mesh names.
    pub search_domains: Vec<String>,
    /// The chosen exit node, or `None` for mesh-only routing.
    pub exit_node: Option<String>,
    /// Devices this phone can choose as an exit node.
    pub exit_nodes: Vec<String>,
}

/// Per-Core VPN state shared with the engine host.
#[derive(Default)]
pub(crate) struct VpnState {
    exit_node: Mutex<Option<String>>,
    upstream_dns: Mutex<Vec<IpAddr>>,
    active: AtomicBool,
    #[cfg(feature = "vpn")]
    l3: Mutex<Option<std::sync::Arc<filament_peerloop::l3::L3>>>,
}

impl VpnState {
    pub(crate) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn set_active(&self, on: bool) {
        self.active.store(on, Ordering::Release);
    }

    pub(crate) fn exit_node(&self) -> Option<String> {
        self.exit_node.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn set_exit_node(&self, name: Option<String>) {
        *self.exit_node.lock().unwrap_or_else(|p| p.into_inner()) = name;
    }

    pub(crate) fn upstream_dns(&self) -> Vec<IpAddr> {
        self.upstream_dns.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn set_upstream_dns(&self, servers: Vec<IpAddr>) {
        *self.upstream_dns.lock().unwrap_or_else(|p| p.into_inner()) = servers;
    }

    #[cfg(feature = "vpn")]
    pub(crate) fn set_l3(&self, l3: std::sync::Arc<filament_peerloop::l3::L3>) {
        *self.l3.lock().unwrap_or_else(|p| p.into_inner()) = Some(l3);
    }

    #[cfg(feature = "vpn")]
    pub(crate) fn l3(&self) -> Option<std::sync::Arc<filament_peerloop::l3::L3>> {
        self.l3.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    #[cfg(feature = "vpn")]
    pub(crate) fn clear_l3(&self) {
        self.l3.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}

fn vpn_routes(exit_node: bool) -> Vec<String> {
    #[cfg(feature = "vpn")]
    {
        return filament_peerloop::l3::exit_route::vpn_routes(exit_node);
    }
    #[cfg(not(feature = "vpn"))]
    {
        let mut routes = vec![
            filament_overlay::prefix_cidr(),
            filament_overlay::prefix_v4_cidr(),
        ];
        if exit_node {
            routes.push("0.0.0.0/0".to_string());
            routes.push("::/0".to_string());
        }
        routes
    }
}

fn split_cidr(cidr: &str) -> Option<VpnPrefix> {
    let (address, prefix) = cidr.split_once('/')?;
    Some(VpnPrefix { address: address.to_string(), prefix: prefix.parse().ok()? })
}

fn parse_upstream(servers: Vec<String>) -> Result<Vec<IpAddr>, CoreError> {
    servers
        .into_iter()
        .map(|s| s.trim().parse::<IpAddr>().map_err(|_| CoreError::Usage(format!("'{s}' is not an IP address for upstream DNS"))))
        .collect()
}

fn known_devices(dir: &Path) -> Result<Vec<String>, CoreError> {
    let store = DeviceStore::open(dir);
    let records = store.devices_snapshot().map_err(crate::store_err)?;
    let mut names: Vec<String> = records
        .iter()
        .filter_map(|record| {
            filament_peerloop::recv::store::record_label(record)
                .map(str::to_string)
                .or_else(|| record["name"].as_str().map(str::to_string))
        })
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

pub(crate) fn plan(dir: &Path, state: &VpnState) -> Result<VpnPlan, CoreError> {
    let key = OverlayKey::in_dir(dir)
        .existing_public_key_bytes()
        .ok_or_else(|| CoreError::Identity("this device has no overlay key yet".into()))?;
    let exit_node = state.exit_node();
    let addresses = vec![
        VpnPrefix { address: filament_overlay::addr_from_pubkey(&key).to_string(), prefix: 128 },
        VpnPrefix { address: filament_overlay::addr_v4_from_pubkey(&key).to_string(), prefix: 32 },
    ];
    let routes = vpn_routes(exit_node.is_some())
        .iter()
        .filter_map(|c| split_cidr(c))
        .collect();
    let (label, alias) = if filament_peerloop::access_store::PersistentAccessStore::has_files(dir) {
        match filament_peerloop::access_store::PersistentAccessStore::open_shared(dir) {
            Ok(ps) => (
                filament_peerloop::access_store::mesh_label_of(ps.store()),
                filament_peerloop::access_store::current_mesh_name(
                    ps.store(),
                    filament_peerloop::access_store::now_utc_secs(),
                ),
            ),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };
    let mut search_domains = Vec::new();
    for mesh in [label, alias].into_iter().flatten() {
        for domain in dns::vpn_dns(Some(&mesh)).search {
            if !search_domains.contains(&domain) {
                search_domains.push(domain);
            }
        }
    }
    Ok(VpnPlan {
        addresses,
        routes,
        dns_server: dns::RESPONDER_V6.to_string(),
        search_domains,
        exit_node,
        exit_nodes: known_devices(dir)?,
    })
}

impl Core {
    /// The current VPN interface plan (mesh addresses/routes/DNS, plus default
    /// routes when an exit node is selected).
    pub fn vpn_plan(&self) -> Result<VpnPlan, CoreError> {
        plan(&self.dir, &self.vpn)
    }

    /// Choose the exit node by device name, or clear it with `None`.
    pub fn vpn_set_exit_node(&self, name: Option<String>) -> Result<VpnPlan, CoreError> {
        if let Some(name) = &name {
            let known = known_devices(&self.dir)?;
            if !known.iter().any(|n| n == name) {
                return Err(CoreError::Usage(format!("no known device named '{name}'")));
            }
        }
        self.vpn.set_exit_node(name);
        self.vpn_plan()
    }

    /// Give the core the descriptor an Android `VpnService` established and
    /// the phone's current upstream DNS servers. Returns the interface plan.
    pub fn vpn_install_tun(&self, fd: i32, upstream_dns: Vec<String>) -> Result<VpnPlan, CoreError> {
        let servers = parse_upstream(upstream_dns)?;
        #[cfg(all(target_os = "android", feature = "vpn"))]
        {
            filament_peerloop::l3::tun::install_vpn_fd(fd);
            self.vpn.set_active(true);
            self.vpn.set_upstream_dns(servers);
            self.vpn_plan()
        }
        #[cfg(not(all(target_os = "android", feature = "vpn")))]
        {
            let _ = (fd, servers);
            Err(CoreError::Usage("a VpnService descriptor is only valid on Android in the VPN profile".into()))
        }
    }

    /// Swap the live endpoint to a new descriptor after the VpnService
    /// re-establishes the interface with an updated route set (exit node on
    /// or off). Peers, routes and pumps stay up.
    pub fn vpn_replace_tun(&self, fd: i32) -> Result<VpnPlan, CoreError> {
        #[cfg(all(target_os = "android", feature = "vpn"))]
        {
            filament_peerloop::l3::tun::install_vpn_fd(fd);
            if let Some(l3) = self.vpn.l3() {
                let result = match self.runtime_handle() {
                    Some(handle) => std::thread::scope(|scope| {
                        scope
                            .spawn(move || handle.block_on(l3.replace_fd_tun()))
                            .join()
                            .unwrap_or_else(|_| Err(anyhow::anyhow!("tun swap thread panicked")))
                    }),
                    None => Err(anyhow::anyhow!("the overlay runtime is not running")),
                };
                result.map_err(|e| CoreError::Engine(format!("replace VPN tun: {e}")))?;
            }
            self.vpn_plan()
        }
        #[cfg(not(all(target_os = "android", feature = "vpn")))]
        {
            let _ = fd;
            Err(CoreError::Usage("a VpnService descriptor is only valid on Android in the VPN profile".into()))
        }
    }

    /// Release the VPN descriptor and clear the live overlay reference. The
    /// VpnService calls this when the person turns availability off.
    pub fn vpn_clear_tun(&self) {
        #[cfg(all(target_os = "android", feature = "vpn"))]
        {
            filament_peerloop::l3::tun::clear_vpn_fd();
            self.vpn.clear_l3();
        }
        self.vpn.set_active(false);
    }

    fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime
            .lock()
            .ok()
            .and_then(|rt| rt.as_ref().map(|rt| rt.handle().clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn is_default_route(net: IpAddr, len: u8) -> bool {
        len == 0 && net.is_unspecified()
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("tunlion-vpn-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn the_vpn_plan_carries_the_mesh_routes_until_an_exit_node_is_chosen() {
        let dir = temp_dir("plan");
        OverlayKey::in_dir(&dir).public_key_bytes().unwrap();
        let state = VpnState::default();
        let mesh = plan(&dir, &state).unwrap();
        assert_eq!(mesh.addresses.len(), 2);
        assert_eq!(mesh.addresses[0].prefix, 128);
        assert_eq!(mesh.addresses[1].prefix, 32);
        assert_eq!(mesh.dns_server, dns::RESPONDER_V6.to_string());
        let defaults: Vec<&VpnPrefix> = mesh
            .routes
            .iter()
            .filter(|r| {
                is_default_route(r.address.parse().unwrap(), r.prefix)
            })
            .collect();
        assert!(defaults.is_empty(), "mesh-only VPN must not capture other traffic");
        assert!(mesh.routes.iter().any(|r| r.address == "fdf1:1af7:c30d::" && r.prefix == 48));
        assert!(mesh.routes.iter().any(|r| r.address == "198.18.0.0" && r.prefix == 15));

        state.set_exit_node(Some("exit".into()));
        let exit = plan(&dir, &state).unwrap();
        assert_eq!(exit.exit_node.as_deref(), Some("exit"));
        let has = |address: &str| exit.routes.iter().any(|r| r.address == address && r.prefix == 0);
        assert!(has("0.0.0.0"), "v4 default route added");
        assert!(has("::"), "v6 default route added");

        state.set_exit_node(None);
        let off = plan(&dir, &state).unwrap();
        assert!(!off.routes.iter().any(|r| r.prefix == 0), "turning it off removes both defaults");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn choosing_an_unknown_exit_node_is_refused() {
        let dir = temp_dir("unknown-exit");
        OverlayKey::in_dir(&dir).public_key_bytes().unwrap();
        let core = Core::open(&dir).unwrap();
        assert!(matches!(
            core.vpn_set_exit_node(Some("ghost".into())),
            Err(CoreError::Usage(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
