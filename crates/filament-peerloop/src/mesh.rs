//! The mesh packet plane, as the peer loop sees it.
//!
//! The receive loop owns the ROUTING decisions: which peer announced which
//! address, whether its signature and sequence are fresh, and when a route must
//! be retracted. It does not own the packet endpoint. Creating a TUN device (or
//! a userspace netstack), writing the OS hosts file and knowing this machine's
//! host name are host work, so they arrive through [`crate::host::HostServices`]
//! and this module defines the object that host hands back.
//!
//! What lives here is pure: the interface name the loop must name to the kernel,
//! the mode selector, the device-name sanitizer, the advertised-prefix parse
//! and the two-gate route rule. None of it touches a file, a setting or a
//! terminal, so a caller can test the routing policy without a TUN.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use filament_overlay::Announce;
use filament_transport::net::Transport;

pub mod route;
pub use route::{RouteAcceptance, RouteFacts, RouteNews, RouteRefusal, accept_advertised, decide_route, route_news};

/// The TUN interface name the daemon creates for the overlay.
pub const IFNAME: &str = "tunlion0";

/// How the overlay's packet endpoint is provided.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum L3Mode {
    /// Kernel TUN when it can be created, else the userspace netstack. The default.
    Auto,
    /// Force the kernel TUN; fail if it can't be created.
    Kernel,
    /// Force the userspace smoltcp netstack (zero privilege; containers/CI/no-sudo).
    Userspace,
}

/// The OS a kernel-overlay decision is made for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayPlatform {
    Linux,
    Macos,
    Windows,
    Android,
    Other,
}

impl OverlayPlatform {
    /// The platform this binary is running on.
    pub const fn host() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "android") {
            Self::Android
        } else {
            Self::Other
        }
    }

    /// These platforms have a kernel TUN backend. Linux, macOS and Windows open
    /// one through the OS; Android's is the descriptor a `VpnService` hands the
    /// app, available only while that VPN is up.
    pub const fn has_kernel_backend(self) -> bool {
        matches!(self, Self::Linux | Self::Macos | Self::Windows | Self::Android)
    }
}

/// The kernel-TUN right this process has now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelRights {
    /// A kernel TUN can be opened now (root, CAP_NET_ADMIN, helper, elevated).
    Present,
    /// The platform can grant the right with one privilege step; it is not in place.
    Missing,
    /// No kernel TUN can be opened now (Android before the VPN is up, a blocked host, unknown OS).
    Unavailable,
}

/// What the caller asked for, before the platform and rights are applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayPreference {
    /// Kernel when the platform and rights allow it, userspace otherwise.
    Auto,
    /// Require the kernel TUN; start fails if it cannot open.
    RequireKernel,
    /// Force the zero-privilege userspace netstack.
    Userspace,
}

impl OverlayPreference {
    /// Resolve the persisted `l3-mode` setting and the `--userspace`/env override.
    /// The environment override wins over the setting, as it always has.
    pub fn from_setting(setting: Option<&str>, userspace_env: bool) -> Self {
        if userspace_env {
            Self::Userspace
        } else {
            match setting {
                Some("kernel") => Self::RequireKernel,
                Some("userspace") => Self::Userspace,
                _ => Self::Auto,
            }
        }
    }
}

/// The one overlay-mode decision: kernel only where the platform has a kernel
/// backend and the right is present; userspace elsewhere. Explicit preferences
/// override the default.
pub fn overlay_mode(platform: OverlayPlatform, rights: KernelRights, preference: OverlayPreference) -> L3Mode {
    match preference {
        OverlayPreference::Userspace => L3Mode::Userspace,
        OverlayPreference::RequireKernel => L3Mode::Kernel,
        OverlayPreference::Auto if platform.has_kernel_backend() && rights == KernelRights::Present => L3Mode::Kernel,
        OverlayPreference::Auto => L3Mode::Userspace,
    }
}

/// What gives this platform the kernel overlay and system-wide device names
/// (both need the same privilege): the one hint every message prints. On
/// Windows the per-user daemon is not elevated; the overlay service
/// (`l3::tun::overlay_svc`), installed once with an administrator's
/// approval, gives it both. Pure.
pub const fn kernel_overlay_how(platform: OverlayPlatform) -> &'static str {
    match platform {
        OverlayPlatform::Linux => "the installed service (`tunlion up --install`, asks for sudo once)",
        OverlayPlatform::Macos => "the network helper (`tunlion up --install`)",
        // Never an elevated per-user install: a tunlion.exe in a folder the
        // user can change, run as Administrator, lets any program the user
        // runs act as Administrator (`l3::tun::user_writable_refusal`). The
        // service runs its own copy from Program Files.
        OverlayPlatform::Windows => {
            "the overlay service (`tunlion up --install`, one administrator approval; the desktop installer offers it too)"
        }
        OverlayPlatform::Android => "the tunlion app's VPN, on in the app",
        OverlayPlatform::Other => "nothing on this system yet",
    }
}

/// The mode for this host with the rights it has now. A build without the
/// l3 data plane has no kernel TUN backend to unlock.
pub fn host_overlay_mode(preference: OverlayPreference) -> L3Mode {
    overlay_mode(OverlayPlatform::host(), host_kernel_rights(), preference)
}

#[cfg(feature = "l3")]
fn host_kernel_rights() -> KernelRights {
    crate::l3::tun::kernel_rights()
}

#[cfg(not(feature = "l3"))]
fn host_kernel_rights() -> KernelRights {
    KernelRights::Unavailable
}

/// Machine-readable health of this node's L3 packet endpoint.
///
/// `state` is deliberately limited to three words so a script can gate on it:
///
/// - `ready`: a live [`MeshTunnel`] exists and `bind`/`dial` can work.
/// - `starting`: the endpoint is being created (the daemon has not published a
///   result yet). Never interchangeable with `ready`.
/// - `down`: no live endpoint; `reason` says why in one line.
///
/// `mode` distinguishes `kernel` (TUN/Wintun), `userspace` (smoltcp netstack) and
/// `none` (no endpoint). A derived overlay address is NOT evidence that either
/// mode is live, which is the bug this type exists to make unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct L3Status {
    pub state: String,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// A kernel endpoint can be live (IPv6 + routes) while its native IPv4
    /// address failed to install, and then IPv4 overlay traffic cannot use the
    /// adapter even though a derived v4 address still prints (incident: a Windows device).
    /// The cause, when that happened; absent when v4 is fine or not applicable.
    #[serde(default, rename = "v4Problem", skip_serializing_if = "Option::is_none")]
    pub v4_problem: Option<String>,
}

impl L3Status {
    /// A live endpoint that can bind and dial.
    pub fn ready(mode: &str) -> Self {
        Self { state: "ready".into(), mode: mode.into(), reason: None, v4_problem: None }
    }

    /// The same status, recording that native IPv4 is not installed.
    pub fn with_v4_problem(mut self, problem: Option<String>) -> Self {
        self.v4_problem = problem;
        self
    }

    /// No endpoint yet, but startup is in progress.
    pub fn starting(mode: &str) -> Self {
        Self { state: "starting".into(), mode: mode.into(), reason: None, v4_problem: None }
    }

    /// No live endpoint. `reason` is the operator-facing cause, never empty.
    pub fn down(mode: &str, reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            state: "down".into(),
            mode: mode.into(),
            reason: Some(if reason.trim().is_empty() {
                "no live L3 endpoint".to_string()
            } else {
                reason
            }),
            v4_problem: None,
        }
    }

    /// Is this endpoint live enough to bind/dial?
    pub fn is_ready(&self) -> bool {
        self.state == "ready"
    }
}

/// The mode word for a live endpoint.
pub fn l3_mode_word(userspace: bool) -> &'static str {
    if userspace {
        "userspace"
    } else {
        "kernel"
    }
}

/// The device name for a peer's overlay entry: the name its link
/// PROVED (a pair proof or a certificate), else the first 20 hex characters
/// (80 bits, as strong as the overlay address) of its verified overlay key. A name a peer chose for itself in its signaling
/// presence never becomes a mesh name.
pub fn l3_peer_name(verified_name: Option<&str>, key: &[u8; 32]) -> String {
    match verified_name {
        Some(n) => n.to_string(),
        None => crate::device_ref::DeviceRef::for_key(key, None).key_name,
    }
}

/// The overlay name a verified fleet hello may give its entry: its proved
/// petname, sanitized. A claimed name renames nothing; the entry keeps its
/// key name.
pub fn fleet_overlay_name(proven_name: Option<&str>) -> Option<String> {
    proven_name.map(sanitize_host)
}

/// Which verified overlay peer a device-name dial means, from each verified
/// peer's proved link name (if any) and overlay key. The name is met with the
/// key by the one resolver ([`crate::device_name::key_named`]) over these
/// peers: a proved name equal to `name` (DNS names are case-insensitive), or a
/// key name or prefix. A presence name is never a source. A name two devices
/// answer is `None`, so the dial refuses it.
pub fn resolve_dial_peer(name: &str, peers: &[(Option<String>, [u8; 32])]) -> Option<[u8; 32]> {
    let fold = |n: &str| sanitize_host(n).to_ascii_lowercase();
    let known: Vec<crate::device_name::Known> = peers
        .iter()
        .map(|(proved, key)| crate::device_name::Known {
            name: proved.as_deref().map(fold).unwrap_or_default(),
            key: Some(*key),
            addr: None,
            is_self: false,
        })
        .collect();
    let want = fold(name);
    crate::device_name::key_named(&known, &std::collections::HashMap::new(), &want)
}

/// Device-name sanitizer: keep [a-z0-9.-], strip `user@`, trim dashes.
///
/// Pure so the same rule names the local record and a peer's record.
pub fn sanitize_host(name: &str) -> String {
    // If name contains @, extract just the hostname part (user@host -> host)
    let base = name.split('@').last().unwrap_or(name);
    let s: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    s.trim_matches('-').to_string()
}

/// One accepted overlay connection, however the host provides it: a kernel
/// TCP stream or a userspace netstack stream. The loop only needs the async
/// byte-stream traits, so the concrete type stays with the host.
pub trait MeshStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

impl<T> MeshStream for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

/// Every overlay address this device has: the IPv6 one, then the IPv4 one
/// when dual-stack gives it one. Mesh DNS answers a device name with both, and
/// a client tries the IPv4 answer first, so a port published on one family
/// alone is refused by name. A published port listens on each. Pure.
pub fn overlay_bind_set(v6: Option<Ipv6Addr>, v4: Option<Ipv4Addr>) -> Vec<IpAddr> {
    v6.map(IpAddr::V6).into_iter().chain(v4.map(IpAddr::V4)).collect()
}

/// A listening overlay socket, however the host provides it.
#[async_trait::async_trait]
pub trait MeshListener: Send + Sync {
    /// The next connection and its overlay source address.
    async fn accept(&self) -> Result<(Box<dyn MeshStream>, IpAddr), String>;
}

/// The mesh packet endpoint the receive loop drives.
///
/// Every method is a decision the loop already made, carried out by the host:
/// install or retract a route, record a peer's name and address, sign this
/// node's announce, or open a connection over the overlay. The host owns the
/// device and the files; the loop owns the policy.
///
/// A host that cannot provide an endpoint returns no value from
/// [`crate::host::HostServices::l3_start`], so the loop serves with no overlay
/// and says why. It never constructs one of these itself.
#[async_trait::async_trait]
pub trait MeshTunnel: Send + Sync + 'static {
    /// This node's v6 overlay address (crypto mode only).
    fn my_addr(&self) -> Option<Ipv6Addr>;
    /// This node's v4 overlay address, when dual-stack is on.
    fn my_addr_v4(&self) -> Option<Ipv4Addr>;
    /// Is the endpoint the userspace netstack (no kernel TUN, no host firewall)?
    fn is_userspace(&self) -> bool;
    /// Is the packet endpoint itself still alive? A run-time failure (the TUN
    /// read loop ended, the netstack poll task died) must be able to downgrade
    /// a previously published `ready`; the default is honest for hosts that
    /// cannot tell.
    fn l3_live(&self) -> bool {
        true
    }
    /// Re-check the endpoint's owned OS state after an environment change or
    /// wake. Synchronous and non-blocking: queue or drop work, never await.
    fn check_overlay(&self) {}
    /// Why the kernel endpoint's native IPv4 address or route is missing, if it
    /// is. A userspace endpoint has no native address to miss.
    fn native_v4_problem(&self) -> Option<String> {
        None
    }
    /// This node's identity addrs, when it has a signing identity.
    fn identity_addrs(&self) -> Option<(Ipv6Addr, Ipv4Addr)>;
    /// Record `name` -> overlay addresses in the name table.
    async fn names_insert(&self, pid: &str, name: &str, v6: Ipv6Addr, v4: Option<Ipv4Addr>);
    /// Rebuild the served names from the recorded ones.
    async fn refresh_names(&self);
    /// Sign this node's address bound to `cb`; `None` without an identity.
    fn make_announce(&self, cb: &[u8]) -> Option<Announce>;
    /// What this node serves and says about itself in its next announces
    /// (`mesh::route::served_prefixes`). True when it changed.
    fn set_served(&self, _served: route::Served) -> bool {
        false
    }
    /// The `exit-node` setting, applied to the installed routes now.
    async fn set_exit_pref(&self, _pref: route::ExitPref) {}
    /// The routers whose exit route is installed here, and the one in use.
    fn exits(&self) -> route::Exits {
        route::Exits::default()
    }
    /// The addresses this device's links use now, read from the live
    /// transports: kept off an exit route (`L3::set_link_underlay`).
    async fn set_link_underlay(&self, _addrs: Vec<std::net::IpAddr>) {}
    /// Correct a peer's recorded name after its certificate names it.
    async fn rename_peer(&self, pid: &str, name: &str) -> bool;
    /// Every peer on the overlay with the transport its packets ride.
    async fn peers_with_transport(&self) -> Vec<(String, IpAddr, Arc<dyn Transport>)>;
    /// Reconcile kernel routes with the live transports.
    async fn reconcile_routes(&self);
    /// Retract every route a link id installed.
    async fn remove_by_pid(&self, pid: &str);
    /// Stop this link's datagram pump and drop its registry entry, keeping its
    /// routes and admitted-key binding until a replacement announces.
    async fn end_link_pump(&self, pid: &str);
    /// Whether a live datagram pump reads link `pid` on transport `t` now
    /// (`recv::dispatch` re-attaches an answering link that has none).
    fn pumping(&self, pid: &str, t: &Arc<dyn Transport>) -> bool;
    /// Accept `seq` from `pubkey` if it is strictly fresh.
    async fn accept_seq(&self, pubkey: &[u8; 32], seq: u64) -> bool;
    /// Whether `seq` from `pubkey` would be accepted, without recording it.
    async fn seq_is_fresh(&self, pubkey: &[u8; 32], seq: u64) -> bool;
    /// Attach a verified link of a peer to the overlay (its datagram pump and
    /// gate entry), without routing to it.
    async fn attach_peer(
        &self,
        pid: &str,
        who: &str,
        v6: IpAddr,
        v4: Option<Ipv4Addr>,
        device_key: Option<[u8; 32]>,
        t: Arc<dyn Transport>,
    );
    /// Point the peer's host route at link `pid`: called only with
    /// `link_manager::route_link`'s answer (`recv::l3_route`). Its v4 address
    /// follows while its key holds it (`l3::v4_owner`).
    async fn route_host(&self, pid: &str, v6: IpAddr, t: Arc<dyn Transport>);
    /// The inbound gate's drop counters and tracked flows (`status --json`).
    fn access_report(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    fn datagram_report(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
    /// Re-read the host's access inputs now (after `expose` changed them).
    async fn refresh_access(&self) {}
    /// Install (or withdraw, with an empty list) the prefixes a peer carries.
    async fn set_peer_subnets(&self, pid: &str, t: &Arc<dyn Transport>, cidrs: &[String]);
    /// The overlay address recorded for a link id.
    async fn peer_overlay_of(&self, pid: &str) -> Option<IpAddr>;
    /// Resolve a device name (bare or `<name>.<mesh>`) to its v6 overlay
    /// address: exactly one device, or nothing.
    async fn addr_of(&self, name: &str) -> Option<Ipv6Addr>;
    /// Open an overlay connection to `dst:port`.
    async fn dial(&self, dst: Ipv6Addr, port: u16) -> Result<Box<dyn MeshStream>, String>;
    /// Listen on `port` on this node's overlay address.
    async fn bind(&self, port: u16) -> Result<Box<dyn MeshListener>, String>;
    /// The overlay addresses a published port listens on (see
    /// [`overlay_bind_set`]). Read again on every reconcile, so a port follows
    /// the device's addresses when they change.
    fn listen_addrs(&self) -> Vec<IpAddr> {
        overlay_bind_set(self.my_addr(), self.my_addr_v4())
    }
    /// Listen on TCP `port` on this device's overlay addresses in front of
    /// the host (the built-in ssh server): the peers' packets to it reach the
    /// daemon's own stack, never the host's. A host without a packet plane
    /// cannot.
    async fn capture_listen(&self, _port: u16) -> Result<Box<dyn MeshListener>, String> {
        Err("this overlay cannot serve a port of its own".to_string())
    }
    /// The device key behind a peer's overlay address, and this device's
    /// name for it: who a connection [`MeshTunnel::capture_listen`] accepted
    /// came from. `None`: unknown.
    fn device_at(&self, _addr: IpAddr) -> Option<([u8; 32], String)> {
        None
    }
    /// Serve the named-services front door on overlay ports 80 and 443,
    /// forwarding each service to `target(port)`. Returns, per port, why it
    /// could not be served.
    async fn start_service_door(&self, _target: Arc<dyn Fn(u16) -> Option<String> + Send + Sync>) -> Vec<(u16, String)> {
        vec![(80, "this overlay cannot serve a port of its own".to_string())]
    }
    /// Listen on `port` on ONE of [`MeshTunnel::listen_addrs`], and nowhere
    /// else. Any other address is refused.
    async fn bind_on(&self, addr: IpAddr, port: u16) -> Result<Box<dyn MeshListener>, String>;
    /// Is `addr` a verified overlay peer?
    async fn is_verified_peer(&self, addr: IpAddr) -> bool;
    /// Every link's registry verdict now, said by the receive loop every
    /// pass: a verified peer is a route AND an Up link, and a route is kept
    /// until its link is Down.
    fn note_link_verdicts(&self, verdicts: Vec<(String, filament_proto::link_liveness::Liveness)>);
}

#[cfg(test)]
mod dial_name_tests {
    use super::{l3_peer_name, resolve_dial_peer};

    #[test]
    fn unproved_links_update_no_record_and_rename_nothing() {
        use super::fleet_overlay_name;
        use crate::petname::overlay_record_name;
        // A link that only claims "nas" touches no device record and keeps
        // its key name; a proved name does both.
        assert_eq!(overlay_record_name(None), None);
        assert_eq!(overlay_record_name(Some("nas")).as_deref(), Some("nas"));
        assert_eq!(fleet_overlay_name(None), None);
        assert_eq!(fleet_overlay_name(Some("Nas Box")), Some(super::sanitize_host("Nas Box")));
        // The handlers go through these: no record write or rename keyed by
        // the displayed (possibly claimed) name.
        for (file, src) in [
            ("channel_ready.rs", tunlion_source_scan::source!("recv/dispatch/handlers/channel_ready.rs")),
            ("control_fleet.rs", tunlion_source_scan::source!("recv/dispatch/handlers/control_fleet.rs")),
            ("upkeep.rs", tunlion_source_scan::source!("recv/dispatch/phases/upkeep.rs")),
        ] {
            let code = tunlion_source_scan::production(&src);
            let code = code.as_str();
            for bad in [
                concat!("devices_touch(&", "who"),
                concat!("rename_peer(&pid, &sanitize_host(&", "shown"),
                concat!(".map(|(_, l)| l.", "shown().to_string())"),
            ] {
                assert!(!code.contains(bad), "{file} still has {bad}");
            }
        }
    }

    #[test]
    fn a_presence_name_never_resolves_and_ambiguity_refuses() {
        let a = [0xaa; 32];
        let b = [0xbb; 32];
        // A proved name resolves; the same name with no proof does not.
        assert_eq!(resolve_dial_peer("nas", &[(Some("nas".into()), a)]), Some(a));
        assert_eq!(resolve_dial_peer("nas", &[(None, b)]), None);
        // An unproved peer is named by its key, and resolves only by it.
        assert_eq!(l3_peer_name(None, &b), "bbbbbbbbbbbbbbbbbbbb");
        assert_eq!(resolve_dial_peer("bbbbbbbbbbbbbbbbbbbb", &[(None, b)]), Some(b));
        assert_eq!(resolve_dial_peer(&hex::encode(b), &[(None, b)]), Some(b));
        // A typed prefix resolves as it does for every verb, to one device only.
        assert_eq!(resolve_dial_peer("bbbb", &[(None, b)]), Some(b));
        let mut b2 = b;
        b2[2] = 0xcc;
        assert_eq!(resolve_dial_peer("bbbb", &[(None, b), (None, b2)]), None);
        // Two devices answering one name: refused.
        assert_eq!(resolve_dial_peer("nas", &[(Some("nas".into()), a), (Some("NAS".into()), b)]), None);
        // The same device over two links is not ambiguous.
        assert_eq!(resolve_dial_peer("nas", &[(Some("nas".into()), a), (Some("nas".into()), a)]), Some(a));
    }
}

#[cfg(test)]
mod l3_status_tests {
    use super::*;

    #[test]
    fn three_states_serialize_with_the_documented_shape() {
        let ready = serde_json::to_value(L3Status::ready("kernel")).unwrap();
        assert_eq!(ready, serde_json::json!({"state":"ready","mode":"kernel"}));
        assert!(L3Status::ready("kernel").is_ready());
        assert_eq!(
            serde_json::to_value(L3Status::ready("userspace")).unwrap()["mode"],
            "userspace"
        );

        let down = serde_json::to_value(L3Status::down("none", "no /dev/net/tun")).unwrap();
        assert_eq!(down["state"], "down");
        assert_eq!(down["mode"], "none");
        assert_eq!(down["reason"], "no /dev/net/tun");
        assert!(!L3Status::down("none", "x").is_ready());

        let starting = serde_json::to_value(L3Status::starting("kernel")).unwrap();
        assert_eq!(starting["state"], "starting");
        assert!(!L3Status::starting("kernel").is_ready());
    }

    /// A blank reason must never become an unexplained `down`.
    #[test]
    fn down_always_carries_a_reason() {
        let s = L3Status::down("none", "   ");
        assert_eq!(s.reason.as_deref(), Some("no live L3 endpoint"));
    }

    #[test]
    fn mode_words_are_the_contract_words() {
        assert_eq!(l3_mode_word(true), "userspace");
        assert_eq!(l3_mode_word(false), "kernel");
    }
}

#[cfg(test)]
mod overlay_mode_tests {
    use super::*;

    #[test]
    fn preference_reads_the_setting_and_the_env_override_wins() {
        use OverlayPreference::{Auto, RequireKernel, Userspace};
        assert_eq!(OverlayPreference::from_setting(None, false), Auto);
        assert_eq!(OverlayPreference::from_setting(Some("auto"), false), Auto);
        assert_eq!(OverlayPreference::from_setting(Some("kernel"), false), RequireKernel);
        assert_eq!(OverlayPreference::from_setting(Some("userspace"), false), Userspace);
        assert_eq!(OverlayPreference::from_setting(Some("kernel"), true), Userspace);
    }

    /// The one overlay mode decision: kernel only where the platform has a
    /// kernel backend and the right is present, userspace otherwise.
    #[test]
    fn overlay_mode_covers_every_platform_and_rights_combination() {
        use L3Mode::{Kernel, Userspace};
        use OverlayPreference::{Auto, RequireKernel, Userspace as PrefUserspace};
        use KernelRights::*;
        use OverlayPlatform::*;
        for platform in [Linux, Macos, Windows, Android] {
            assert_eq!(overlay_mode(platform, Present, Auto), Kernel, "{platform:?}");
            assert_eq!(overlay_mode(platform, Missing, Auto), Userspace, "{platform:?}");
            assert_eq!(overlay_mode(platform, Unavailable, Auto), Userspace, "{platform:?}");
        }
        for rights in [Present, Missing, Unavailable] {
            assert_eq!(overlay_mode(Other, rights, Auto), Userspace, "Other {rights:?}");
        }
        for platform in [Linux, Macos, Windows, Android, Other] {
            for rights in [Present, Missing, Unavailable] {
                assert_eq!(overlay_mode(platform, rights, PrefUserspace), Userspace, "{platform:?} {rights:?}");
                // An explicit kernel preference is the caller requiring the
                // kernel backend; only the decision for auto falls back.
                assert_eq!(overlay_mode(platform, rights, RequireKernel), Kernel, "{platform:?} {rights:?}");
            }
        }
    }
}

#[cfg(test)]
mod overlay_check_tests {
    use tunlion_source_scan::{production, source};

    #[test]
    fn environment_changes_and_wake_check_the_overlay() {
        let mesh = production(&source!("mesh.rs"));
        assert!(mesh.contains("fn check_overlay(&self)"), "trait method");
        let stub = production(&source!("recv/mesh_stub.rs"));
        assert!(stub.contains("fn check_overlay(&self)"), "stub method");
        let ctl = source!("recv/dispatch/phases/ctl.rs");
        let wake = ctl.split_once("ReqKind::Wake").unwrap().1.split_once("ReqKind::L3State").unwrap().0;
        assert!(wake.contains(".check_overlay()"), "Wake checks the overlay");
        let completion = source!("recv/dispatch/phases/completion.rs");
        let prober = completion.split_once("fn upgrade_prober").unwrap().1;
        assert!(prober.contains("tick_upgrade_prober().await") && prober.contains(".check_overlay()"), "network change checks");
        let prelude = source!("recv/dispatch/phases/prelude.rs");
        let prelude = prelude.split_once("fn prelude").unwrap().1;
        assert!(prelude.contains("take_wake()") && prelude.contains(".check_overlay()"), "pause/wake checks");
        let lifecycle = production(&source!("recv/lifecycle.rs"));
        let observer = lifecycle.split_once("fn observe(").unwrap().1;
        assert!(observer.contains("wake_seen.store(true") && observer.contains("paused("), "observer hands pause");
        let l3 = production(&source!("l3/mod.rs"));
        let concrete = l3.split_once("impl MeshTunnel for L3").unwrap().1.split_once("\n}").unwrap().0;
        assert!(concrete.contains("fn check_overlay(&self)") && concrete.contains("L3::check_overlay(self)"), "concrete L3 dispatches");
    }
}
