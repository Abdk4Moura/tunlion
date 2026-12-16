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
pub use route::{RouteAcceptance, RoutePolicy, accept_advertised};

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

/// The prefixes this machine offers to carry, parsed from the setting.
///
/// One parser for every announce path, so a route cannot be forwarded by the
/// kernel but omitted from the wire (or the reverse) because two call sites
/// parsed the same setting differently.
pub fn advertised_prefixes(setting: Option<&str>) -> Vec<String> {
    setting
        .unwrap_or_default()
        .split(',')
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect()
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
/// peer's proved link name (if any) and overlay key: a proved name equal to
/// `name`, or, for a key name, a key starting with it. A presence name never
/// matches. `None` when nothing matches or more than one device does.
pub fn resolve_dial_peer(name: &str, peers: &[(Option<String>, [u8; 32])]) -> Option<[u8; 32]> {
    let want = sanitize_host(name);
    let mut hit: Option<[u8; 32]> = None;
    for (proved, key) in peers {
        // DNS names are case-insensitive: `NAS` and `nas` are one name.
        let by_name = proved.as_deref().is_some_and(|n| sanitize_host(n).eq_ignore_ascii_case(&want));
        let by_key = crate::device_ref::DeviceRef::matches_key(name, key);
        if !(by_name || by_key) {
            continue;
        }
        match hit {
            Some(k) if k != *key => return None,
            _ => hit = Some(*key),
        }
    }
    hit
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

/// `Robin-MacBook.local` -> `robin-macbook`: the first DNS label, lowercased,
/// with anything outside [a-z0-9-] turned into `-`, so the name works as a
/// DNS label. Falls back to "device" when nothing usable is left.
pub fn short_host_label(host: &str) -> String {
    let first = host.trim().split('.').next().unwrap_or("");
    let mut label = String::new();
    for c in first.chars() {
        let c = c.to_ascii_lowercase();
        let c = if c.is_ascii_alphanumeric() || c == '-' {
            c
        } else {
            '-'
        };
        if c == '-' && (label.is_empty() || label.ends_with('-')) {
            continue;
        }
        label.push(c);
    }
    let label: String = label.trim_end_matches('-').chars().take(63).collect();
    let label = label.trim_end_matches('-').to_string();
    if label.is_empty() {
        "device".to_string()
    } else {
        label
    }
}

/// Which advertised prefixes may actually be installed from one peer.
///
/// TWO GATES, both required, and they answer different questions:
///
/// - `accept_routes` is the RECEIVER's decision: "do I take routes from this
///   device at all". Off by default, per peer.
/// - `authorized` is the OWNER's decision, carried by a signed CAP_ROUTE grant
///   naming that exact prefix as its resource.
///
/// Requiring both is not belt-and-braces. The grant says the owner designated
/// this device to carry this prefix; accept-routes says this machine wants to
/// route through it. A device can be legitimately granted a prefix that a given
/// peer still has no business sending its traffic through, and a peer can want
/// routes from a device the owner never authorized. Neither implies the other.
///
/// A verified signature on the advertisement is a THIRD, prior condition handled
/// by the caller (`Announce::verify_routes`): it establishes who said it, which
/// is what makes asking these two questions meaningful at all.
pub fn installable_routes<F>(
    advertised: &[String],
    accept_routes: bool,
    authorized: F,
) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    if !accept_routes {
        // Cheap and total: no grant can override the receiver declining.
        return Vec::new();
    }
    advertised
        .iter()
        .filter(|c| authorized(c))
        .cloned()
        .collect()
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
    /// Correct a peer's recorded name after its certificate names it.
    async fn rename_peer(&self, pid: &str, name: &str) -> bool;
    /// Every peer on the overlay with the transport its packets ride.
    async fn peers_with_transport(&self) -> Vec<(String, IpAddr, Arc<dyn Transport>)>;
    /// Reconcile kernel routes with the live transports.
    async fn reconcile_routes(&self);
    /// Retract every route a link id installed.
    async fn remove_by_pid(&self, pid: &str);
    /// Accept `seq` from `pubkey` if it is strictly fresh.
    async fn accept_seq(&self, pubkey: &[u8; 32], seq: u64) -> bool;
    /// Attach a verified peer to the overlay.
    async fn add_peer(
        &self,
        pid: &str,
        who: &str,
        v6: IpAddr,
        v4: Option<Ipv4Addr>,
        device_key: Option<[u8; 32]>,
        t: Arc<dyn Transport>,
    );
    /// The inbound gate's drop counters and tracked flows (`status --json`).
    fn access_report(&self) -> serde_json::Value {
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
            ("channel_ready.rs", include_str!("recv/dispatch/handlers/channel_ready.rs")),
            ("control_fleet.rs", include_str!("recv/dispatch/handlers/control_fleet.rs")),
            ("upkeep.rs", include_str!("recv/dispatch/phases/upkeep.rs")),
        ] {
            let code = &src[..src.find("#[cfg(test)]").unwrap_or(src.len())];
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
        // Too short a prefix is not a key name (64 bits is not enough).
        assert_eq!(resolve_dial_peer("bbbb", &[(None, b)]), None);
        assert_eq!(resolve_dial_peer("bbbbbbbbbbbbbbbb", &[(None, b)]), None);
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
