//! The Android VPN's plan: what the platform VpnService carries.
//!
//! The core decides addresses, routes, DNS and exit-node selection here so the
//! Kotlin app only renders and applies this plan. A device may be the exit
//! node only while the overlay accepted a default route through it (an owner
//! grant at rank 2 or more, decided by `mesh::route::decide_route`). The
//! grant means in use: unless this phone says none (or names another granted
//! router), the granted exit node carries its internet traffic
//! (`mesh::route::exit_choice`, the same choice the overlay's route table
//! makes). The plan adds exactly the default routes through the exit node in
//! use, and drops them the moment the decision takes them out
//! ([`exit_through`]).

use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::{Core, CoreError};
use filament_peerloop::mesh::route::{exit_choice, ExitPref};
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
    /// The exit node in use (or the one this phone named, when it carries
    /// nothing now), or `None` for mesh-only routing.
    pub exit_node: Option<String>,
    /// Why the chosen exit node carries no traffic now (no default route is
    /// in `routes`), or `None` while it does or none is chosen.
    pub exit_node_refusal: Option<String>,
    /// Devices this phone can choose as an exit node: those the owner granted
    /// it as one, whose default route the overlay accepted.
    pub exit_nodes: Vec<String>,
    /// The picker's rows, and the value of the row picked.
    pub exit_rows: Vec<VpnExitRow>,
    pub exit_picked: String,
    /// Every other known device, with why it cannot be the exit node.
    pub exit_refused: Vec<VpnExitRefusal>,
}

/// One row of the exit node picker: what [`Core::vpn_set_exit_node`] takes,
/// and its label.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VpnExitRow {
    pub value: String,
    pub label: String,
}

/// A known device that cannot be the exit node, and why, in the words the
/// person reads.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VpnExitRefusal {
    pub name: String,
    pub reason: String,
}

/// Why a device cannot be this phone's exit node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExitRefusal {
    /// No known device has this name.
    Unknown,
    /// It is not linked on the overlay now (or the VPN is off).
    NotConnected,
    /// Linked, but no default route through it was decided: no owner grant of
    /// `route:0.0.0.0/0` or `route:::/0` on it signed at rank 2, or it does
    /// not offer itself as an exit node.
    NotAllowed,
}

impl ExitRefusal {
    pub(crate) fn words(self) -> &'static str {
        match self {
            ExitRefusal::Unknown => "no known device has this name",
            ExitRefusal::NotConnected => "not connected over the VPN now",
            ExitRefusal::NotAllowed => {
                "not allowed: needs an owner grant of its exit routes (passkey, Touch ID or the recovery phrase) and the device offering them"
            }
        }
    }
}

/// What the overlay has installed now: each linked peer's overlay address
/// (v6) with the prefixes installed through it
/// (`filament_peerloop::l3::L3::installed_routes`). Empty without an overlay.
pub(crate) type Installed = Vec<(IpAddr, Vec<(IpAddr, u8)>)>;

/// Per-Core VPN state shared with the engine host.
#[derive(Default)]
pub(crate) struct VpnState {
    exit_node: Mutex<ExitPref>,
    upstream_dns: Mutex<Vec<IpAddr>>,
    active: AtomicBool,
    #[cfg(feature = "vpn")]
    l3: Mutex<Option<std::sync::Arc<filament_peerloop::l3::L3>>>,
}

/// Where the choice is kept, as `ExitPref::value` writes it. No file is the
/// default, the granted one.
const EXIT_FILE: &str = "exit-node";

fn load_exit_blocking(dir: &Path) -> ExitPref {
    ExitPref::parse(std::fs::read_to_string(dir.join(EXIT_FILE)).ok().as_deref())
}

fn save_exit_blocking(dir: &Path, wanted: &ExitPref) -> std::io::Result<()> {
    std::fs::write(dir.join(EXIT_FILE), wanted.value())
}

/// The picker: the granted exit node (the default), each router by name, Off.
/// The routers' rows and marks are every client's (`api::exit_choices`).
fn exit_rows(allowed: &[String], in_use: Option<&str>, wanted: &ExitPref) -> Vec<VpnExitRow> {
    let row = |value: String, label: String| VpnExitRow { value, label };
    let mut rows = vec![row(ExitPref::Granted.value(), "Use the granted exit node".into())];
    let shared = crate::api_types::exit_choices(allowed, in_use, &wanted.value(), &[]);
    rows.extend(shared.rows.into_iter().filter(|(v, _)| *v != ExitPref::Off.value()).map(|(v, l)| row(v, l)));
    rows.push(row(ExitPref::Off.value(), "Off".into()));
    rows
}

impl VpnState {
    /// The state with the exit choice this phone kept.
    pub(crate) fn kept(dir: &Path) -> Self {
        Self { exit_node: Mutex::new(load_exit_blocking(dir)), ..Self::default() }
    }

    pub(crate) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) fn set_active(&self, on: bool) {
        self.active.store(on, Ordering::Release);
    }

    pub(crate) fn exit_node(&self) -> ExitPref {
        self.exit_node.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn set_exit_node(&self, wanted: ExitPref) {
        *self.exit_node.lock().unwrap_or_else(|p| p.into_inner()) = wanted;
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

/// The interface routes: the mesh, plus the default routes installed through
/// the exit node (`through_exit`, already the answer of [`exit_through`]).
fn vpn_routes(through_exit: &[(IpAddr, u8)]) -> Vec<String> {
    #[cfg(feature = "vpn")]
    {
        filament_peerloop::l3::exit_route::vpn_routes(through_exit)
    }
    #[cfg(not(feature = "vpn"))]
    {
        // No overlay in this profile, so nothing is installed through anyone.
        let _ = through_exit;
        vec![filament_overlay::prefix_cidr(), filament_overlay::prefix_v4_cidr()]
    }
}

/// THE rule on this phone: may `name` be the exit node, and through which
/// default routes. It reads the overlay's installed routes, the ones the
/// route decision put there, and asks `exit_route::exit_defaults` of them, so
/// the plan, the offered list and the choice cannot disagree with what is
/// routed. A device is matched by its key: the overlay address derives from
/// the device key its announce was verified with.
pub(crate) fn exit_through(
    records: &[serde_json::Value],
    installed: &Installed,
    name: &str,
) -> Result<Vec<(IpAddr, u8)>, ExitRefusal> {
    use filament_peerloop::recv::store::{record_key, record_label};
    let named: Vec<&serde_json::Value> = records.iter().filter(|r| record_label(r) == Some(name)).collect();
    if named.is_empty() {
        return Err(ExitRefusal::Unknown);
    }
    let overlays: Vec<IpAddr> = named
        .iter()
        .filter_map(|r| record_key(r))
        .map(|k| IpAddr::V6(filament_overlay::addr_from_pubkey(&k)))
        .collect();
    let linked: Vec<&(IpAddr, Vec<(IpAddr, u8)>)> = installed.iter().filter(|(o, _)| overlays.contains(o)).collect();
    if linked.is_empty() {
        return Err(ExitRefusal::NotConnected);
    }
    let through: Vec<(IpAddr, u8)> = linked.iter().flat_map(|(_, p)| p.iter().copied()).collect();
    #[cfg(feature = "vpn")]
    let allowed = !filament_peerloop::l3::exit_route::exit_defaults(&through).is_empty();
    #[cfg(not(feature = "vpn"))]
    let allowed = false;
    if !allowed {
        return Err(ExitRefusal::NotAllowed);
    }
    Ok(through)
}

fn split_cidr(cidr: &str) -> Option<VpnPrefix> {
    let (address, prefix) = cidr.split_once('/')?;
    Some(VpnPrefix { address: address.to_string(), prefix: prefix.parse().ok()? })
}

/// `Granted` in place of the router it would choose anyway (`exit_choice`).
fn keep_default(wanted: ExitPref, allowed: &[String]) -> ExitPref {
    match &wanted {
        ExitPref::Router(name) if exit_choice(&ExitPref::Granted, allowed).as_ref() == Some(name) => ExitPref::Granted,
        _ => wanted,
    }
}

fn parse_upstream(servers: Vec<String>) -> Result<Vec<IpAddr>, CoreError> {
    servers
        .into_iter()
        .map(|s| s.trim().parse::<IpAddr>().map_err(|_| CoreError::Usage(format!("'{s}' is not an IP address for upstream DNS"))))
        .collect()
}

fn device_records(dir: &Path) -> Result<Vec<serde_json::Value>, CoreError> {
    DeviceStore::open(dir).devices_snapshot().map_err(crate::store_err)
}

fn known_devices(records: &[serde_json::Value]) -> Vec<String> {
    let mut names: Vec<String> = records
        .iter()
        .filter_map(|record| filament_peerloop::recv::store::record_label(record).map(str::to_string))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The overlay's exit nodes: the routers whose exit route it accepted
/// (`allowed`) and the one in use (`chosen`), as `L3::exits` reports them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExitsNow {
    pub(crate) allowed: Vec<String>,
    pub(crate) chosen: Option<String>,
}

pub(crate) fn plan(dir: &Path, state: &VpnState, installed: &Installed, exits: &ExitsNow) -> Result<VpnPlan, CoreError> {
    let key = OverlayKey::in_dir(dir)
        .existing_public_key_bytes()
        .ok_or_else(|| CoreError::Identity("this device has no overlay key yet".into()))?;
    let records = device_records(dir)?;
    let addresses = vec![
        VpnPrefix { address: filament_overlay::addr_from_pubkey(&key).to_string(), prefix: 128 },
        VpnPrefix { address: filament_overlay::addr_v4_from_pubkey(&key).to_string(), prefix: 32 },
    ];
    let wanted = state.exit_node();
    let exit_node = exits.chosen.clone().or(match &wanted {
        ExitPref::Router(r) => Some(r.clone()),
        _ => None,
    });
    let (through_exit, exit_node_refusal) = match exit_node.as_deref().map(|n| exit_through(&records, installed, n)) {
        None => (Vec::new(), None),
        Some(Ok(through)) if exits.chosen == exit_node => (through, None),
        Some(Ok(_)) => (Vec::new(), Some(ExitRefusal::NotAllowed.words().to_string())),
        Some(Err(why)) => (Vec::new(), Some(why.words().to_string())),
    };
    let routes = vpn_routes(&through_exit).iter().filter_map(|c| split_cidr(c)).collect();
    let mut exit_nodes = Vec::new();
    let mut exit_refused = Vec::new();
    for name in known_devices(&records) {
        if exits.allowed.contains(&name) {
            exit_nodes.push(name);
            continue;
        }
        let why = exit_through(&records, installed, &name).err().unwrap_or(ExitRefusal::NotAllowed);
        exit_refused.push(VpnExitRefusal { name, reason: why.words().to_string() });
    }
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
    let exit_rows = exit_rows(&exit_nodes, exits.chosen.as_deref(), &wanted);
    Ok(VpnPlan {
        exit_rows,
        exit_picked: wanted.value(),
        addresses,
        routes,
        dns_server: dns::RESPONDER_V6.to_string(),
        search_domains,
        exit_node,
        exit_node_refusal,
        exit_nodes,
        exit_refused,
    })
}

impl Core {
    /// The current VPN interface plan (mesh addresses/routes/DNS, plus the
    /// default routes installed through the exit node while it may be one).
    pub fn vpn_plan(&self) -> Result<VpnPlan, CoreError> {
        plan(&self.dir, &self.vpn, &self.installed_routes(), &self.exits_now())
    }

    /// Choose the exit node: a value of [`VpnPlan::exit_rows`]. Only a router
    /// the plan offers can be named: one the owner granted as an exit node
    /// whose default route the overlay accepted. Naming the router the
    /// default would use keeps the default, so a later grant still applies.
    pub fn vpn_set_exit_node(&self, choice: String) -> Result<VpnPlan, CoreError> {
        let mut wanted = ExitPref::parse(Some(&choice));
        if let ExitPref::Router(name) = &wanted {
            let allowed = self.exits_now().allowed;
            if !allowed.contains(name) {
                let records = device_records(&self.dir)?;
                let why = exit_through(&records, &self.installed_routes(), name).err().unwrap_or(ExitRefusal::NotAllowed);
                return Err(CoreError::Usage(format!("'{name}' cannot be the exit node: {}", why.words())));
            }
            wanted = keep_default(wanted, &allowed);
        }
        save_exit_blocking(&self.dir, &wanted)
            .map_err(|e| CoreError::Io(format!("could not keep the exit node choice: {e}")))?;
        self.vpn.set_exit_node(wanted);
        self.apply_exit_wanted();
        plan(&self.dir, &self.vpn, &self.installed_routes(), &self.exits_now())
    }

    /// Hand this phone's exit choice to the overlay, whose route table
    /// holds only the chosen exit node's default routes.
    fn apply_exit_wanted(&self) {
        #[cfg(feature = "vpn")]
        {
            let (Some(l3), Some(handle)) = (self.vpn.l3(), self.runtime_handle()) else { return };
            let pref = self.vpn.exit_node();
            std::thread::scope(|scope| {
                let _ = scope.spawn(move || handle.block_on(l3.set_exit_pref(pref))).join();
            });
        }
    }

    /// The overlay's exit nodes now; none while it is not running.
    fn exits_now(&self) -> ExitsNow {
        #[cfg(feature = "vpn")]
        {
            let Some(l3) = self.vpn.l3() else { return ExitsNow::default() };
            let e = l3.exits();
            ExitsNow { allowed: e.allowed, chosen: e.chosen }
        }
        #[cfg(not(feature = "vpn"))]
        {
            ExitsNow::default()
        }
    }

    /// The overlay's installed routes now; empty while it is not running.
    fn installed_routes(&self) -> Installed {
        #[cfg(feature = "vpn")]
        {
            let (Some(l3), Some(handle)) = (self.vpn.l3(), self.runtime_handle()) else { return Vec::new() };
            // On a thread of its own, as `vpn_replace_tun` does: the FFI may
            // be called from a thread the runtime drives.
            std::thread::scope(|scope| {
                scope.spawn(move || handle.block_on(l3.installed_routes())).join().unwrap_or_default()
            })
        }
        #[cfg(not(feature = "vpn"))]
        {
            Vec::new()
        }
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

    #[cfg_attr(not(feature = "vpn"), allow(dead_code))]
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
    use filament_peerloop::l3::exit_route::is_default_route;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("tunlion-vpn-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    const DESK: [u8; 32] = [7u8; 32];

    fn with_desk(dir: &Path) {
        DeviceStore::open(dir)
            .with_devices_mut(|records| {
                records.push(serde_json::json!({"label": "desk", "secret": "pair", "deviceKey": hex::encode(DESK)}));
                Ok(())
            })
            .unwrap();
    }

    /// What the overlay installs through the device `desk` when it advertises
    /// `advertised` and the owner's grant behind each prefix is signed at
    /// `rank` (0: none): the route decision the daemon makes
    /// (`RouteBook::judge` over `mesh::route::decide_route`), read back as
    /// the table holds it.
    fn decided(
        book: &mut filament_peerloop::mesh::route::RouteBook<()>,
        link: &std::sync::Arc<()>,
        revision: u64,
        advertised: &[&str],
        rank: u8,
    ) -> Installed {
        use filament_peerloop::mesh::route::RouteBasis;
        book.claim("pid-desk", DESK, "desk", advertised.iter().map(|a| a.to_string()).collect(), link);
        book.judge(RouteBasis { revision, connected: Vec::new(), kernel_routes: true, epoch: 0 }, |_| true, move |_, _| rank);
        let accepted = book.claims().next().map(|c| c.last.accepted.clone()).unwrap_or_default();
        let prefixes = accepted
            .iter()
            .filter_map(|c| {
                let (a, l) = c.split_once('/')?;
                Some((a.parse().ok()?, l.parse().ok()?))
            })
            .collect();
        vec![(IpAddr::V6(filament_overlay::addr_from_pubkey(&DESK)), prefixes)]
    }

    fn defaults(plan: &VpnPlan) -> Vec<String> {
        plan.routes
            .iter()
            .filter(|r| is_default_route(r.address.parse().unwrap(), r.prefix))
            .map(|r| format!("{}/{}", r.address, r.prefix))
            .collect()
    }

    /// The overlay's exit nodes for a synthetic `installed`, as the route
    /// table would report them: the devices with a default route accepted
    /// through them, and `mesh::route::exit_choice` over them.
    fn exits_for(dir: &Path, state: &VpnState, installed: &Installed) -> ExitsNow {
        let records = device_records(dir).unwrap();
        let allowed: Vec<String> =
            known_devices(&records).into_iter().filter(|n| exit_through(&records, installed, n).is_ok()).collect();
        let chosen = filament_peerloop::mesh::route::exit_choice(&state.exit_node(), &allowed);
        ExitsNow { allowed, chosen }
    }

    fn plan_now(dir: &Path, state: &VpnState, installed: &Installed) -> VpnPlan {
        plan(dir, state, installed, &exits_for(dir, state, installed)).unwrap()
    }

    /// Granted is in use: the plan carries the exit node's default routes
    /// from the start, and None takes them out.
    #[test]
    fn the_granted_exit_node_is_in_use_until_this_phone_says_none() {
        // The link the router announce arrived on; the route book holds it weakly.
        let link = std::sync::Arc::new(());
        let dir = temp_dir("plan");
        OverlayKey::in_dir(&dir).public_key_bytes().unwrap();
        with_desk(&dir);
        let state = VpnState::default();
        let mut book = Default::default();
        let mesh_only = plan_now(&dir, &state, &Vec::new());
        assert_eq!(mesh_only.addresses.len(), 2);
        assert_eq!(mesh_only.addresses[0].prefix, 128);
        assert_eq!(mesh_only.addresses[1].prefix, 32);
        assert_eq!(mesh_only.dns_server, dns::RESPONDER_V6.to_string());
        assert!(defaults(&mesh_only).is_empty(), "nothing granted: mesh only");
        assert!(mesh_only.routes.iter().any(|r| r.address == "fdf1:1af7:c30d::" && r.prefix == 48));
        assert!(mesh_only.routes.iter().any(|r| r.address == "198.18.0.0" && r.prefix == 15));

        let installed = decided(&mut book, &link, 1, &["0.0.0.0/0", "::/0"], 2);
        let exit = plan_now(&dir, &state, &installed);
        assert_eq!(exit.exit_node.as_deref(), Some("desk"), "the grant is in use");
        let has = |address: &str| exit.routes.iter().any(|r| r.address == address && r.prefix == 0);
        assert!(has("0.0.0.0"), "v4 default route added");
        assert!(has("::"), "v6 default route added");

        state.set_exit_node(ExitPref::Off);
        let off = plan_now(&dir, &state, &installed);
        assert!(!off.routes.iter().any(|r| r.prefix == 0), "none removes both defaults");
        assert_eq!(off.exit_node, None);
        assert_eq!(off.exit_nodes, vec!["desk".to_string()], "still offered");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Turn off is a choice, not a session: a restart keeps it.
    #[test]
    fn turning_the_exit_node_off_stays_off_after_a_restart() {
        let dir = temp_dir("exit-off-restart");
        OverlayKey::in_dir(&dir).public_key_bytes().unwrap();
        let core = Core::open(&dir).unwrap();
        assert_eq!(core.vpn.exit_node(), ExitPref::Granted, "the default");
        core.vpn_set_exit_node("none".into()).unwrap();
        drop(core);
        assert_eq!(Core::open(&dir).unwrap().vpn.exit_node(), ExitPref::Off);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A known device with no owner grant of its exit routes (nothing decided
    /// installed through it) is never offered, cannot be chosen, and adds no
    /// default route: choosing it would send every packet into a tunnel that
    /// carries none of them.
    #[test]
    fn an_ungranted_device_is_no_exit_node_and_adds_no_default_route() {
        let dir = temp_dir("ungranted-exit");
        OverlayKey::in_dir(&dir).public_key_bytes().unwrap();
        DeviceStore::open(&dir)
            .with_devices_mut(|records| {
                records.push(serde_json::json!({"label": "desk", "secret": "pair", "deviceKey": hex::encode([7u8; 32])}));
                Ok(())
            })
            .unwrap();
        let core = Core::open(&dir).unwrap();
        assert!(core.vpn_plan().unwrap().exit_nodes.is_empty(), "an ungranted device is not offered");
        let chosen = core.vpn_set_exit_node("desk".into());
        assert!(matches!(chosen, Err(CoreError::Usage(_))), "an ungranted device cannot be chosen: {chosen:?}");
        let plan = core.vpn_plan().unwrap();
        assert!(!plan.routes.iter().any(|r| r.prefix == 0), "no default route without an installed exit route");
        assert_eq!(plan.exit_node, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Granted at rank 2: offered and in use, both default routes.
    /// Ungranted, or granted only with the owner key file (rank 1): not
    /// offered, a named one refused, no default route. Revoked while in use:
    /// both default routes go at once and the plan says why.
    #[test]
    fn the_exit_node_follows_the_installed_route_decision() {
        // The link the router announce arrived on; the route book holds it weakly.
        let link = std::sync::Arc::new(());
        let dir = temp_dir("granted-exit");
        OverlayKey::in_dir(&dir).public_key_bytes().unwrap();
        with_desk(&dir);
        let both = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
        for rank in [0u8, 1] {
            let mut book = Default::default();
            let installed = decided(&mut book, &link, 1, &["0.0.0.0/0", "::/0"], rank);
            let state = VpnState::default();
            let p = plan_now(&dir, &state, &installed);
            assert!(p.exit_nodes.is_empty(), "rank {rank}: not offered");
            assert_eq!(p.exit_refused.len(), 1);
            assert!(p.exit_refused[0].reason.starts_with("not allowed"), "{:?}", p.exit_refused);
            state.set_exit_node(ExitPref::Router("desk".into()));
            let p = plan_now(&dir, &state, &installed);
            assert!(defaults(&p).is_empty(), "rank {rank}: no default route");
            assert!(p.exit_node_refusal.as_deref().unwrap().starts_with("not allowed"));
        }

        let mut book = Default::default();
        let granted = decided(&mut book, &link, 1, &["0.0.0.0/0", "::/0"], 2);
        let state = VpnState::default();
        let on = plan_now(&dir, &state, &granted);
        assert_eq!(on.exit_nodes, vec!["desk".to_string()]);
        assert!(on.exit_refused.is_empty());
        assert_eq!(on.exit_node_refusal, None);
        assert_eq!(defaults(&on), both, "granted at rank 2: both default routes");

        // Only the v4 default accepted: only the v4 default added.
        let mut v4book = Default::default();
        let v4 = decided(&mut v4book, &link, 1, &["0.0.0.0/0"], 2);
        assert_eq!(defaults(&plan_now(&dir, &state, &v4)), vec!["0.0.0.0/0".to_string()]);

        // The grant revoked: the decision withdraws the routes, the plan drops them.
        state.set_exit_node(ExitPref::Router("desk".into()));
        let revoked = decided(&mut book, &link, 2, &["0.0.0.0/0", "::/0"], 0);
        let off = plan_now(&dir, &state, &revoked);
        assert!(defaults(&off).is_empty(), "a revoke removes both default routes");
        assert!(off.exit_nodes.is_empty());
        assert_eq!(off.exit_node.as_deref(), Some("desk"), "the named choice stays; it carries nothing");
        assert!(off.exit_node_refusal.as_deref().unwrap().starts_with("not allowed"));

        // The router stops serving it: the same.
        let mut wbook = Default::default();
        decided(&mut wbook, &link, 1, &["0.0.0.0/0", "::/0"], 3);
        let withdrawn = decided(&mut wbook, &link, 2, &[], 3);
        assert!(defaults(&plan_now(&dir, &state, &withdrawn)).is_empty(), "a withdrawal removes them");

        // The link gone: no default route either.
        let gone = plan_now(&dir, &state, &Vec::new());
        assert!(defaults(&gone).is_empty());
        assert_eq!(gone.exit_node_refusal.as_deref(), Some(ExitRefusal::NotConnected.words()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_picker_offers_the_default_first_and_picking_its_router_keeps_the_default() {
        let one = vec!["desk".to_string()];
        let two = vec!["desk".to_string(), "lab".to_string()];
        let rows = exit_rows(&one, Some("desk"), &ExitPref::Granted);
        let shown: Vec<(&str, &str)> = rows.iter().map(|r| (r.value.as_str(), r.label.as_str())).collect();
        assert_eq!(shown, [("granted", "Use the granted exit node"), ("desk", "desk (in use)"), ("none", "Off")]);
        assert_eq!(keep_default(ExitPref::Router("desk".into()), &one), ExitPref::Granted);
        assert_eq!(keep_default(ExitPref::Router("desk".into()), &two), ExitPref::Router("desk".into()));
        for p in [ExitPref::Granted, ExitPref::Off, ExitPref::Router("desk".into())] {
            assert_eq!(ExitPref::parse(Some(&p.value())), p);
        }
    }

    #[test]
    fn choosing_an_unknown_exit_node_is_refused() {
        let dir = temp_dir("unknown-exit");
        OverlayKey::in_dir(&dir).public_key_bytes().unwrap();
        let core = Core::open(&dir).unwrap();
        assert!(matches!(
            core.vpn_set_exit_node("ghost".into()),
            Err(CoreError::Usage(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
