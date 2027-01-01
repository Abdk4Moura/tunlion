//! Interfaces by capability, never by name (spec section 6).
//!
//! The adapter reports every up interface with its flags and addresses. The
//! core decides what to do on each from the flags alone: Ethernet, Wi-Fi,
//! WireGuard, ZeroTier, Tailscale, tunlion's own overlay, USB tethering and a
//! Hyper-V switch are all just "an interface that can (or cannot) multicast".
//! `name` is carried for display in `doctor` and for the user's own opt-out;
//! no decision here reads it.

use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub up: bool,
    pub loopback: bool,
    pub multicast: bool,
    pub broadcast: bool,
    pub point_to_point: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addr {
    pub ip: IpAddr,
    pub prefix: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// OS interface index (used to pick the egress for multicast).
    pub index: u32,
    /// Display only (doctor, opt-out matching done by the adapter).
    pub name: String,
    pub flags: Flags,
    pub addrs: Vec<Addr>,
    /// The user turned discovery off on this interface.
    pub opted_out: bool,
    /// The OS classes this network as public (Windows "Public" profile):
    /// nothing is announced or probed on it.
    pub public_network: bool,
}

/// What the interface can carry, from its flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Multicast and/or broadcast reach the link: beacons go to the group.
    Shared,
    /// Point-to-point or no multicast/broadcast (most VPN tunnels): bounded
    /// unicast probe, neighbor hints, remembered addresses.
    PointToPoint,
    Loopback,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Shared => "shared",
            Class::PointToPoint => "p2p",
            Class::Loopback => "loopback",
        }
    }
    pub fn parse(s: &str) -> Option<Class> {
        match s {
            "shared" => Some(Class::Shared),
            "p2p" => Some(Class::PointToPoint),
            "loopback" => Some(Class::Loopback),
            _ => None,
        }
    }
}

pub fn classify(f: &Flags) -> Class {
    if f.loopback {
        Class::Loopback
    } else if !f.point_to_point && (f.multicast || f.broadcast) {
        Class::Shared
    } else {
        Class::PointToPoint
    }
}

/// The most hosts a sweep of one prefix may cover: a /22 worth.
pub const SWEEP_MAX_HOSTS: usize = 1024;
/// The shortest IPv4 prefix that is swept at all.
pub const SWEEP_MIN_PREFIX_V4: u8 = 22;

/// The mechanisms used on one interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub multicast_v4: bool,
    pub multicast_v6: bool,
    /// Subnet broadcast addresses (one per IPv4 address with a prefix < 31).
    pub broadcast: Vec<Ipv4Addr>,
    /// Unicast probe targets (point-to-point interfaces only).
    pub sweep: Vec<IpAddr>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        !self.multicast_v4 && !self.multicast_v6 && self.broadcast.is_empty() && self.sweep.is_empty()
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) }
}

/// Hosts of an IPv4 prefix, without the network and broadcast addresses
/// (except for /31 and /32) and without `own`. Empty when the prefix is
/// shorter than [`SWEEP_MIN_PREFIX_V4`].
pub fn sweep_hosts(net: Ipv4Addr, prefix: u8, own: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    if !(SWEEP_MIN_PREFIX_V4..=32).contains(&prefix) {
        return Vec::new();
    }
    let mask = v4_mask(prefix);
    let base = u32::from(net) & mask;
    let size: u64 = 1u64 << (32 - prefix as u32);
    let (first, last) = if prefix >= 31 { (0, size - 1) } else { (1, size - 2) };
    (first..=last)
        .map(|i| Ipv4Addr::from(base + i as u32))
        .filter(|ip| !own.contains(ip))
        .take(SWEEP_MAX_HOSTS)
        .collect()
}

/// Decide the mechanisms for one interface. `routes` are on-link IPv4 routes
/// the OS has through this interface (`10.8.0.2/32 dev wg0`), used as extra
/// sweep prefixes on point-to-point links where the address itself is a /32.
pub fn plan(i: &Interface, routes: &[(Ipv4Addr, u8)]) -> Plan {
    let mut p = Plan::default();
    if !i.flags.up || i.opted_out || i.public_network {
        return p;
    }
    let class = classify(&i.flags);
    let own: Vec<Ipv4Addr> = i
        .addrs
        .iter()
        .filter_map(|a| match a.ip {
            IpAddr::V4(v) => Some(v),
            _ => None,
        })
        .collect();
    match class {
        Class::Loopback => {}
        Class::Shared => {
            p.multicast_v4 = i.flags.multicast && !own.is_empty();
            p.multicast_v6 = i.flags.multicast && i.addrs.iter().any(|a| a.ip.is_ipv6());
            if i.flags.broadcast {
                for a in &i.addrs {
                    if let IpAddr::V4(v) = a.ip {
                        if a.prefix < 31 {
                            p.broadcast.push(Ipv4Addr::from(u32::from(v) | !v4_mask(a.prefix)));
                        }
                    }
                }
            }
        }
        Class::PointToPoint => {
            let mut prefixes: Vec<(Ipv4Addr, u8)> = i
                .addrs
                .iter()
                .filter_map(|a| match a.ip {
                    IpAddr::V4(v) => Some((v, a.prefix)),
                    _ => None,
                })
                .collect();
            prefixes.extend_from_slice(routes);
            let mut seen = std::collections::BTreeSet::new();
            for (net, len) in prefixes {
                for h in sweep_hosts(net, len, &own) {
                    if seen.len() >= SWEEP_MAX_HOSTS {
                        break;
                    }
                    if seen.insert(h) {
                        p.sweep.push(IpAddr::V4(h));
                    }
                }
            }
        }
    }
    p
}

// ------------------------------------------------- local-network candidates --
//
// The class above says how discovery reaches an interface. Whether an address
// may be offered to a peer, remembered for it or dialed is a different
// question: an address on a network that lives inside one host (a container
// or VM bridge, a veth, tunlion's own overlay) means nothing on any other
// host, and the same address repeats on many hosts (docker0 is 172.17.0.1
// nearly everywhere), so a dial for one device reaches another, or this host.

/// What network an interface is on, for [`lan_candidate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A network other hosts share: Ethernet, Wi-Fi, USB tethering, a VPN
    /// such as WireGuard or Tailscale.
    Shared,
    Loopback,
    /// A bridge or virtual pair that exists inside this host for containers
    /// or VMs.
    HostInternal,
    /// tunlion's own overlay: it reaches a peer only through a link that is
    /// already up.
    Overlay,
}

/// Name prefixes of host-internal networks: Docker (`docker0`,
/// `docker_gwbridge`), libvirt (`virbr*`), CNI, Podman, LXC/LXD, VirtualBox
/// host-only, VMware, and the Windows NAT switches of WSL and Hyper-V's
/// Default Switch. Docker's own networks (`br-` and twelve hex digits) and
/// veth pairs are matched in [`host_internal_name`], so that OpenWrt's
/// `br-lan` and a Hyper-V external switch (`vEthernet (<name>)`, which
/// bridges a real network) stay shared.
const HOST_INTERNAL: &[&str] =
    &["docker", "virbr", "cni", "podman", "lxc", "lxdbr", "vboxnet", "vmnet", "vethernet (wsl", "vethernet (default switch)"];

fn host_internal_name(lower: &str) -> bool {
    let docker_net = lower.strip_prefix("br-").is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    let veth = lower.starts_with("veth") && !lower.starts_with("vethernet");
    docker_net || veth || HOST_INTERNAL.iter().any(|p| lower.starts_with(p))
}

/// tunlion's overlay interface name prefix (Linux and Windows; on macOS it
/// is a `utun`, known by its overlay address).
const OVERLAY_NAME: &str = "tunlion";

/// tunlion's overlay prefixes. They equal `filament_overlay::prefix_cidr`
/// and `prefix_v4_cidr` (pinned by a CLI test); not a dependency, because the
/// overlay crate must stay out of a transport graph built without the mesh.
pub const OVERLAY_PREFIXES: [&str; 2] = ["fdf1:1af7:c30d::/48", "198.18.0.0/15"];

/// Is `ip` in tunlion's overlay ([`OVERLAY_PREFIXES`])?
pub fn overlay_addr(ip: IpAddr) -> bool {
    OVERLAY_PREFIXES.iter().filter_map(|c| parse_net(c)).any(|(net, len)| in_net(ip, net, len))
}

pub fn kind(i: &Interface) -> Kind {
    let name = i.name.to_ascii_lowercase();
    if i.flags.loopback {
        Kind::Loopback
    } else if name.starts_with(OVERLAY_NAME) || i.addrs.iter().any(|a| overlay_addr(a.ip)) {
        Kind::Overlay
    } else if host_internal_name(&name) {
        Kind::HostInternal
    } else {
        Kind::Shared
    }
}

fn in_net(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip.to_canonical(), net) {
        (IpAddr::V4(a), IpAddr::V4(n)) if len <= 32 => {
            let m = v4_mask(len);
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) if len <= 128 => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len as u32) };
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

/// Our interface `ip` is on-link through: the one whose prefix holds it, the
/// longest prefix winning. `None` when `ip` is reached through a router.
pub fn on_link(ifs: &[Interface], ip: IpAddr) -> Option<&Interface> {
    ifs.iter()
        .flat_map(|i| i.addrs.iter().map(move |a| (i, a)))
        .filter(|(_, a)| a.prefix > 0 && in_net(ip, a.ip, a.prefix))
        .max_by_key(|(_, a)| a.prefix)
        .map(|(i, _)| i)
}

/// One item of the interface membership setting (`only`/`include` and
/// `avoid`): an interface name, a CIDR, or a named group.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Item {
    Name(String),
    Net(IpAddr, u8),
}

/// The networks a named group stands for: `tailscale` (100.64.0.0/10) and
/// `docker` (172.17.0.0/16, the docker0 default).
pub fn group_nets(item: &str) -> Vec<(IpAddr, u8)> {
    match item.to_ascii_lowercase().as_str() {
        "tailscale" => vec![(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10)],
        "docker" => vec![(IpAddr::V4(Ipv4Addr::new(172, 17, 0, 0)), 16)],
        _ => Vec::new(),
    }
}

/// A CIDR (`10.0.0.0/8`), or `None`.
pub fn parse_net(item: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = item.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (len <= if ip.is_ipv4() { 32 } else { 128 }).then_some((ip, len))
}

fn parse_item(item: &str) -> Vec<Item> {
    let item = item.trim();
    if item.is_empty() {
        return Vec::new();
    }
    if let Some((ip, len)) = parse_net(item) {
        return vec![Item::Net(ip, len)];
    }
    let groups = group_nets(item);
    if !groups.is_empty() {
        return groups.into_iter().map(|(ip, len)| Item::Net(ip, len)).collect();
    }
    vec![Item::Name(item.to_ascii_lowercase())]
}

/// The user's interface membership: the shared `interfaces` setting store
/// (`{"m":"only"|"avoid","i":"<csv>"}`), written by `tunlion set only` /
/// `include` / `avoid`. Direct-path host candidates and local discovery
/// both read it through [`Membership::says`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    only: bool,
    items: Vec<Item>,
}

impl Membership {
    /// Decode the store value. Empty or unreadable is no word at all.
    pub fn parse(raw: &str) -> Membership {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) else { return Membership::default() };
        let only = match v["m"].as_str() {
            Some("only") => true,
            Some("avoid") => false,
            _ => return Membership::default(),
        };
        let items = v["i"].as_str().unwrap_or("").split(',').flat_map(parse_item).collect();
        Membership { only, items }
    }

    /// The user's word on `ip`, on the interface named `name` when it is
    /// known: `Some(true)` listed under `only`, `Some(false)` listed under
    /// `avoid` or left out of an `only` list, `None` no word. An `only` list
    /// says nothing about an address none of its items can be judged
    /// against (a list of names, and no interface name to compare).
    pub fn says(&self, name: Option<&str>, ip: IpAddr) -> Option<bool> {
        let mut judged = false;
        let mut hit = false;
        for it in &self.items {
            match it {
                Item::Net(net, len) => {
                    judged = true;
                    hit |= in_net(ip, *net, *len);
                }
                Item::Name(n) => {
                    if let Some(name) = name {
                        judged = true;
                        hit |= name.eq_ignore_ascii_case(n);
                    }
                }
            }
        }
        match (self.only, hit) {
            (_, true) => Some(self.only),
            (true, false) if judged => Some(false),
            _ => None,
        }
    }
}

/// The one decision on local-network addresses: may `ip` be offered to a
/// peer, remembered for it, or dialed? `on` is the interface `ip` is on: ours
/// for an address we advertise, our on-link interface ([`on_link`]) for a
/// peer's address, `None` for a peer's address reached through a router.
///
/// Never an address that cannot be dialed without a scope
/// ([`crate::record::advertisable`]). Otherwise the user's membership
/// setting decides when it names the address or its interface; failing that,
/// IPv4 link-local, tunlion's overlay, and anything on a loopback,
/// host-internal or overlay interface are not candidates.
pub fn lan_candidate(ip: IpAddr, on: Option<&Interface>, user: &Membership) -> bool {
    let ip = ip.to_canonical();
    if !crate::record::advertisable(&ip) {
        return false;
    }
    if let Some(word) = user.says(on.map(|i| i.name.as_str()), ip) {
        return word;
    }
    let link_local_v4 = matches!(ip, IpAddr::V4(v) if v.is_link_local());
    !link_local_v4 && !overlay_addr(ip) && on.is_none_or(|i| kind(i) == Kind::Shared)
}

/// The networks this device is on that a router could carry for peers:
/// each IPv4 network one of its up interfaces holds, as `(prefix, interface
/// name)`, in interface order, each once. The local-network decision
/// ([`lan_candidate`]) picks them, so a container bridge, a veth, the
/// overlay, a loopback or a link-local address is never one. The interface
/// membership setting is left out: it says which paths links take, not which
/// networks this device is on. Host routes (/31, /32) are one address, not a
/// network. IPv4 only, because forwarding for peers is IPv4 only. Pure.
pub fn lan_networks(ifs: &[Interface]) -> Vec<(String, String)> {
    let none = Membership::default();
    let mut out: Vec<(String, String)> = Vec::new();
    for i in ifs.iter().filter(|i| i.flags.up) {
        for a in &i.addrs {
            let IpAddr::V4(v4) = a.ip else { continue };
            if !(1..=30).contains(&a.prefix) || !lan_candidate(a.ip, Some(i), &none) {
                continue;
            }
            let cidr = format!("{}/{}", Ipv4Addr::from(u32::from(v4) & v4_mask(a.prefix)), a.prefix);
            if !out.iter().any(|(c, _)| *c == cidr) {
                out.push((cidr, i.name.clone()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The networks a device reports are the LAN candidates the daemon
    /// itself uses: never a container bridge, a veth, the overlay, the
    /// loopback, a link-local or a single address.
    #[test]
    fn only_shared_ipv4_networks_are_reported() {
        let up = ETHER;
        let down = Flags { up: false, ..ETHER };
        let ifs = vec![
            iface("eth0", up, &[("192.168.1.20", 24), ("169.254.7.1", 16), ("fd00::20", 64)]),
            iface("wlp2s0", up, &[("10.0.5.9", 16), ("10.0.6.1", 16)]),
            iface("docker0", up, &[("172.17.0.1", 16)]),
            iface("br-0123456789ab", up, &[("172.18.0.1", 16)]),
            iface("veth12ab", up, &[("172.19.0.1", 16)]),
            iface("tunlion0", TUN, &[("198.18.0.7", 15)]),
            iface("lo", LO, &[("127.0.0.1", 8)]),
            iface("tailscale0", TUN, &[("100.64.1.2", 32)]),
            iface("eth1", down, &[("192.168.9.2", 24)]),
        ];
        assert_eq!(
            lan_networks(&ifs),
            vec![("192.168.1.0/24".to_string(), "eth0".to_string()), ("10.0.0.0/16".to_string(), "wlp2s0".to_string())]
        );
    }

    fn iface(name: &str, flags: Flags, addrs: &[(&str, u8)]) -> Interface {
        Interface {
            index: 1,
            name: name.to_string(),
            flags,
            addrs: addrs.iter().map(|(ip, prefix)| Addr { ip: ip.parse().unwrap(), prefix: *prefix }).collect(),
            opted_out: false,
            public_network: false,
        }
    }

    const ETHER: Flags = Flags { up: true, loopback: false, multicast: true, broadcast: true, point_to_point: false };
    const TUN: Flags = Flags { up: true, loopback: false, multicast: false, broadcast: false, point_to_point: true };
    const LO: Flags = Flags { up: true, loopback: true, multicast: false, broadcast: false, point_to_point: false };

    /// Every kind of interface a host shows, with the kind it is and whether
    /// an ordinary address on it is a local-network candidate.
    #[test]
    fn every_interface_kind_is_decided() {
        let table: &[(&str, Flags, &str, Kind)] = &[
            ("eth0", ETHER, "192.168.1.20", Kind::Shared),
            ("enp3s0", ETHER, "10.0.0.5", Kind::Shared),
            ("wlan0", ETHER, "192.168.0.11", Kind::Shared),
            ("en0", ETHER, "192.168.0.150", Kind::Shared),
            ("Wi-Fi", ETHER, "192.168.0.96", Kind::Shared),
            ("Ethernet 2", ETHER, "10.1.2.3", Kind::Shared),
            ("br0", ETHER, "192.168.1.2", Kind::Shared),
            ("br-lan", ETHER, "192.168.1.1", Kind::Shared),
            ("vEthernet (External)", ETHER, "192.168.1.30", Kind::Shared),
            ("bridge0", ETHER, "169.254.9.9", Kind::Shared),
            ("usb0", ETHER, "172.20.10.2", Kind::Shared),
            ("wg0", TUN, "10.8.0.2", Kind::Shared),
            ("tailscale0", TUN, "100.107.184.100", Kind::Shared),
            ("utun4", TUN, "100.101.1.1", Kind::Shared),
            ("zt0", ETHER, "10.147.17.4", Kind::Shared),
            ("lo", LO, "127.0.0.1", Kind::Loopback),
            ("lo0", LO, "::1", Kind::Loopback),
            ("docker0", ETHER, "172.17.0.1", Kind::HostInternal),
            ("docker_gwbridge", ETHER, "172.18.0.1", Kind::HostInternal),
            ("br-54f0cc529191", ETHER, "172.18.0.1", Kind::HostInternal),
            ("veth49a30b1", ETHER, "10.200.0.1", Kind::HostInternal),
            ("virbr0", ETHER, "192.168.122.1", Kind::HostInternal),
            ("cni0", ETHER, "10.244.0.1", Kind::HostInternal),
            ("podman0", ETHER, "10.88.0.1", Kind::HostInternal),
            ("lxcbr0", ETHER, "10.0.3.1", Kind::HostInternal),
            ("lxdbr0", ETHER, "10.10.10.1", Kind::HostInternal),
            ("vboxnet0", ETHER, "192.168.56.1", Kind::HostInternal),
            ("vmnet8", ETHER, "192.168.200.1", Kind::HostInternal),
            ("vEthernet (WSL)", ETHER, "172.29.0.1", Kind::HostInternal),
            ("vEthernet (Default Switch)", ETHER, "172.30.0.1", Kind::HostInternal),
            ("tunlion0", TUN, "10.9.9.9", Kind::Overlay),
            ("utun7", TUN, "198.19.146.231", Kind::Overlay),
            ("utun8", TUN, "fdf1:1af7:c30d:bf95:7742:2ad9:809a:f390", Kind::Overlay),
        ];
        let none = Membership::default();
        for (name, flags, ip, want) in table {
            let ip: IpAddr = ip.parse().unwrap();
            let i = iface(name, *flags, &[(&ip.to_string(), 24)]);
            assert_eq!(kind(&i), *want, "{name}");
            let link_local = matches!(ip, IpAddr::V4(v) if v.is_link_local());
            assert_eq!(lan_candidate(ip, Some(&i), &none), *want == Kind::Shared && !link_local, "{name} {ip}");
        }
    }

    /// Addresses whatever interface they are on.
    #[test]
    fn unroutable_and_overlay_addresses_are_never_candidates() {
        let none = Membership::default();
        for ip in ["127.0.0.1", "::1", "0.0.0.0", "::", "169.254.1.1", "fe80::1", "224.0.0.251", "255.255.255.255", "198.18.0.7", "198.19.46.142", "fdf1:1af7:c30d::a"] {
            assert!(!lan_candidate(ip.parse().unwrap(), None, &none), "{ip}");
        }
        for ip in ["192.168.1.4", "46.62.187.220", "2a01:4f9:3090:1c68::2", "100.107.184.100", "fd7a:115c:a1e0::d01:b86b", "::ffff:10.0.0.1"] {
            assert!(lan_candidate(ip.parse().unwrap(), None, &none), "{ip}");
        }
    }

    /// A peer's address that our own docker0 holds the prefix of is routed
    /// into our docker0: not a candidate, though the peer advertised it.
    #[test]
    fn a_peer_address_on_our_host_internal_network_is_not_dialed() {
        let ifs = vec![
            iface("eth0", ETHER, &[("162.35.114.254", 25)]),
            iface("docker0", ETHER, &[("172.17.0.1", 16)]),
            iface("tunlion0", TUN, &[("198.19.146.231", 32)]),
        ];
        let none = Membership::default();
        let peer = |ip: &str| {
            let ip: IpAddr = ip.parse().unwrap();
            lan_candidate(ip, on_link(&ifs, ip), &none)
        };
        assert!(!peer("172.17.0.1"));
        assert!(!peer("172.17.0.5"));
        assert!(peer("162.35.114.200"));
        assert!(peer("46.62.187.220"));
        assert_eq!(on_link(&ifs, "172.17.3.4".parse().unwrap()).map(|i| i.name.as_str()), Some("docker0"));
        assert_eq!(on_link(&ifs, "8.8.8.8".parse().unwrap()), None);
    }

    /// The membership setting decides first: `only`/`include` names a
    /// host-internal interface back in, `avoid` takes a shared one out, and
    /// an `only` list leaves out what it does not name.
    #[test]
    fn the_membership_setting_overrides_the_kind() {
        let docker = iface("docker0", ETHER, &[("172.17.0.1", 16)]);
        let eth = iface("eth0", ETHER, &[("192.168.1.20", 24)]);
        let d: IpAddr = "172.17.0.1".parse().unwrap();
        let e: IpAddr = "192.168.1.20".parse().unwrap();
        let only_docker = Membership::parse(r#"{"m":"only","i":"docker0"}"#);
        assert!(lan_candidate(d, Some(&docker), &only_docker));
        assert!(!lan_candidate(e, Some(&eth), &only_docker));
        let only_group = Membership::parse(r#"{"m":"only","i":"docker"}"#);
        assert!(lan_candidate(d, Some(&docker), &only_group));
        let avoid_eth = Membership::parse(r#"{"m":"avoid","i":"eth0"}"#);
        assert!(!lan_candidate(e, Some(&eth), &avoid_eth));
        assert!(!lan_candidate(d, Some(&docker), &avoid_eth), "avoid of another interface does not include this one");
        let avoid_net = Membership::parse(r#"{"m":"avoid","i":"192.168.0.0/16"}"#);
        assert!(!lan_candidate(e, None, &avoid_net));
        // An explicit include never makes an undialable address dialable.
        let only_lo = Membership::parse(r#"{"m":"only","i":"lo,127.0.0.0/8"}"#);
        assert!(!lan_candidate("127.0.0.1".parse().unwrap(), None, &only_lo));
        // Names cannot judge an address with no interface: no word.
        assert_eq!(only_docker.says(None, e), None);
        assert_eq!(Membership::parse("").says(Some("eth0"), e), None);
        assert_eq!(Membership::parse("garbage").says(Some("eth0"), e), None);
    }
}
