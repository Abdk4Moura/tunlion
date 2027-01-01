//! Exit nodes: accepting a DEFAULT route without cutting your own underlay.
//!
//! A subnet route and a default route look identical in the protocol and are
//! completely different in the kernel. `10.66.0.0/24 dev tunlion0` is additive.
//! `0.0.0.0/0 dev tunlion0` captures every packet the machine sends, including
//! the ones carrying the overlay. Install it naively into the main table and the
//! tunnel's own traffic is routed into the tunnel: the link dies, the route is
//! withdrawn, the link returns, and the machine oscillates. The first packet
//! lost is usually the one to the signaling server, so the node cannot even be
//! told to stop.
//!
//! So a default route goes into a SEPARATE table with a rule pointing at it, and
//! the traffic that must not be captured is carved back out by longest prefix
//! INSIDE that table. Carve-outs live in the exit table rather than as
//! higher-priority rules so that tearing the table down removes them too: a
//! carve-out that outlives its default route is a silent hole in the routing.
//!
//! WHAT IS CARVED OUT, and why each is mandatory rather than tidy:
//!   - the exit peer's own underlay address. Routing the tunnel through the
//!     tunnel is the oscillation above.
//!   - the signaling server, or the node cannot renegotiate, cannot be told to
//!     stop, and cannot recover on its own.
//!   - loopback and link-local, which were never ours to capture.
//!   - RFC1918. An exit node is for reaching the internet; silently capturing
//!     the LAN breaks printers and NAS boxes with no symptom other than "the
//!     network broke when I turned this on". A subnet route deliberately
//!     advertised for a LAN prefix still wins inside the table by being longer.
//!
//! DIRECT LINKS ONLY. `Transport::remote_addr` is `None` for a relay
//! (DataChannel) link, whose path is an ICE candidate pair rather than one UDP
//! 5-tuple, and the TURN servers are handed out by the signaling server at
//! runtime rather than configured. With no knowable underlay address there is no
//! safe carve-out, so a default route offered over a relay is REFUSED rather
//! than guessed at. Routing every packet you send through a TURN relay is
//! pathological anyway; an exit node worth using is a direct link.
//!
//! The `ip` invocations themselves live in `platform::policy_route`, so this
//! module carries no per-platform branching at all and the plan below can be
//! tested anywhere without touching a routing table.
//!
//! ONE DECISION. Which routes this device installs for its exit node now is
//! [`exit_plan`], pure, for every platform ([`Capture`]): Linux a dedicated
//! table (above); macOS the two halves of each default route on the utun
//! (`0.0.0.0/1` + `128.0.0.0/1`, and `::/1` + `8000::/1` when the exit
//! carries IPv6), which beat the system default by length without replacing
//! it, with the underlay pinned around them by host routes through the
//! original gateway, as WireGuard and Tailscale do there (no policy routing
//! on macOS); Android the VPN interface's own route set; elsewhere refused.
//! The platforms only render that decision (`install_plan`, `helper_lines`).

use std::net::IpAddr;

/// The dedicated routing table. High enough to stay clear of the distro tables
/// (local 255, main 254, default 253), and named here rather than inlined so
/// setup and teardown cannot disagree about which table they mean.
pub const EXIT_TABLE: &str = "51820";
/// Rule priority. Below the main-table rule's 32766, and in Linux policy routing
/// a lower number is consulted first.
pub const EXIT_RULE_PRIORITY: &str = "5182";

/// Is this prefix a default route, the thing that cannot go in the main table?
/// The core's exit rule ([`tunlion_access::Prefix::is_exit`]) on the
/// installed form. Every installed prefix was normalized on the way in
/// (`access_gate::parse_prefix`), so a /0 here names the unspecified address;
/// that is asserted, not decided again.
pub fn is_default_route(net: IpAddr, len: u8) -> bool {
    let exit = tunlion_access::Prefix::new(net, len).is_some_and(|p| p.is_exit());
    debug_assert!(!exit || net.is_unspecified(), "an installed prefix is normalized: {net}/{len}");
    exit
}

/// THE answer to "may this peer be the exit node": the default routes
/// installed through it, from the prefixes the route table holds for it
/// ([`super::L3::installed_routes`]). Every prefix there was decided by
/// `mesh::route::decide_route` (a default route needs an owner grant signed
/// at rank 2 or more, on a prefix the peer itself advertised) and applied by
/// `L3::set_peer_subnets`; a revoke, an expiry, a withdrawn advertisement or
/// a lost link takes it out of the table. Empty: it may not be the exit node.
/// IPv4 first, each once.
pub fn exit_defaults(installed: &[(IpAddr, u8)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v4 in [true, false] {
        if let Some((net, len)) = installed.iter().find(|(net, len)| is_default_route(*net, *len) && net.is_ipv4() == v4) {
            out.push(format!("{net}/{len}"));
        }
    }
    out
}

/// The routes a VPN interface carries: the mesh's own addresses, plus the
/// default routes installed through the chosen exit node ([`exit_defaults`]
/// of `through_exit`, the prefixes installed via that peer). Android installs
/// this list on its VpnService interface; a default route no decision
/// installed would capture traffic the tunnel then drops, so none is added
/// for a peer that may not be the exit node.
pub fn vpn_routes(through_exit: &[(IpAddr, u8)]) -> Vec<String> {
    let mut routes = vec![
        filament_overlay::prefix_cidr(),
        filament_overlay::prefix_v4_cidr(),
    ];
    routes.extend(exit_defaults(through_exit));
    routes
}

/// Prefixes that must keep using the ordinary path while a default route is
/// accepted. `underlay` is every address we must still reach directly: the exit
/// peer's real endpoint and the signaling server.
pub fn carve_outs(underlay: &[IpAddr]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ip in underlay {
        // IPv4 ONLY, because the route being installed is the IPv4 default. A v6
        // address cannot be routed `via` a v4 gateway (iproute2 rejects it:
        // "inet6 address is expected"), and it does not need to be: an IPv4
        // default route never captures v6 traffic, so there is nothing to
        // exclude. Mixing them made every install fail on a host whose signaling
        // name has AAAA records, which is most of them. A v6 exit route would
        // need ::/0 and its own v6 gateway, and is not implemented.
        if let IpAddr::V4(v) = ip {
            // Host routes, so they beat anything else in the table no matter
            // what the peer advertises.
            out.push(format!("{v}/32"));
        }
    }
    for fixed in ["127.0.0.0/8", "169.254.0.0/16"].into_iter().chain(PRIVATE_V4) {
        out.push(fixed.to_string());
    }
    out.sort();
    out.dedup();
    out
}

/// The `ip` argument vectors that install the decided [`ExitRoutes`] through
/// `dev`: the bypass as `throw` routes (a lookup that hits one leaves this
/// table and continues in main, where the device's own connected networks, the
/// subnet routes it was granted and its ordinary default route decide as if no
/// exit route existed), then the captured default route. No gateway is named,
/// so the plan holds on a device that has none.
///
/// Returned as data rather than executed, because this is the only way to test
/// code whose failure mode is destroying the connectivity of the machine running
/// the test.
pub fn install_plan(dev: &str, routes: &ExitRoutes) -> Vec<Vec<String>> {
    let mut plan: Vec<Vec<String>> = Vec::new();
    // Carve-outs FIRST. If this dies halfway, a table holding only exceptions is
    // harmless; a table holding only a default route is a disconnected machine.
    for cidr in &routes.bypass {
        plan.push(vec![
            "route".to_string(),
            "replace".to_string(),
            "throw".to_string(),
            cidr.clone(),
            "table".to_string(),
            EXIT_TABLE.to_string(),
        ]);
    }
    for cidr in &routes.capture {
        plan.push(vec![
            "route".into(),
            "replace".into(),
            cidr.clone(),
            "dev".into(),
            dev.to_string(),
            "table".into(),
            EXIT_TABLE.into(),
        ]);
    }
    plan.push(vec![
        "rule".into(),
        "add".into(),
        "from".into(),
        "all".into(),
        "lookup".into(),
        EXIT_TABLE.into(),
        "priority".into(),
        EXIT_RULE_PRIORITY.into(),
    ]);
    plan
}

/// Undo `install_plan`. The RULE goes first: while it exists the table is live,
/// so emptying the table first leaves a rule pointing at nothing, which
/// black-holes rather than falling through to main.
pub fn teardown_plan() -> Vec<Vec<String>> {
    vec![
        vec![
            "rule".into(),
            "del".into(),
            "priority".into(),
            EXIT_RULE_PRIORITY.into(),
        ],
        vec![
            "route".into(),
            "flush".into(),
            "table".into(),
            EXIT_TABLE.into(),
        ],
    ]
}

/// The private IPv4 ranges an exit route never captures, on every platform.
/// An exit node is for reaching the internet; silently capturing the LAN breaks
/// printers and NAS boxes. A granted subnet route inside one is longer and
/// still wins.
pub const PRIVATE_V4: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

/// How this build captures traffic for an exit node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capture {
    /// Linux: a dedicated table and rule ([`install_plan`]); IPv4 only.
    PolicyTable,
    /// macOS: the halves of each default route on the utun, the underlay
    /// pinned through the original gateway, all through the network helper
    /// ([`helper_lines`]).
    SplitDefault,
    /// Android: the VPN interface carries the default routes
    /// ([`vpn_routes`]) and the app's own sockets are kept off it.
    VpnInterface,
    /// Windows and anything else: not implemented, so refused.
    Unsupported,
}

impl Capture {
    /// This build's.
    pub fn here() -> Capture {
        if cfg!(target_os = "android") {
            Capture::VpnInterface
        } else if cfg!(target_os = "linux") {
            Capture::PolicyTable
        } else if cfg!(target_os = "macos") {
            Capture::SplitDefault
        } else {
            Capture::Unsupported
        }
    }

    /// Do the installed routes end with the overlay endpoint? On macOS the
    /// helper session that owns the utun owns them, so a reopened endpoint
    /// starts with none; Linux's table outlives its device.
    pub fn ends_with_endpoint(self) -> bool {
        matches!(self, Capture::SplitDefault)
    }
}

/// The routes one device installs for its exit node: what captures traffic
/// into the overlay, and what is kept on the ordinary path around it. Both as
/// canonical prefixes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitRoutes {
    pub capture: Vec<String>,
    pub bypass: Vec<String>,
}

/// [`exit_plan`]'s answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitPlan {
    /// No exit route: none is chosen, granted and live.
    Idle,
    /// One is chosen but cannot be installed safely here; the reason, one
    /// sentence. Traffic keeps the ordinary path.
    Refused(String),
    Install(ExitRoutes),
}

/// What [`exit_plan`] decides from.
pub struct ExitInputs<'a> {
    /// The default routes installed through the chosen exit node whose link is
    /// up (`L3::live_default_routes`).
    pub defaults: &'a [(IpAddr, u8)],
    /// The exit node's underlay addresses; `None` when its link is a relay,
    /// whose path has no single address to keep off the route.
    pub exit_underlay: Option<&'a [IpAddr]>,
    /// Everything else this device reaches outside the overlay: every other
    /// peer's direct endpoint, the signaling server, STUN and TURN.
    pub underlay: &'a [IpAddr],
}

/// The halves of the default route of each family asked for, which together
/// cover it and each beat it by length. Pure.
pub fn split_halves(v4: bool, v6: bool) -> Vec<String> {
    let mut out = Vec::new();
    if v4 {
        out.extend(["0.0.0.0/1", "128.0.0.0/1"].map(String::from));
    }
    if v6 {
        out.extend(["::/1", "8000::/1"].map(String::from));
    }
    out
}

/// Does `ip` need a host route around a split exit route? Only a public
/// unicast address: a private, shared, link-local, loopback or overlay one is
/// already kept local by a longer route (the connected network, a
/// [`PRIVATE_V4`] bypass, the overlay's own prefix). The helper allows a pin
/// on exactly these, and on [`PRIVATE_V4`]. Pure.
pub fn pinnable(ip: IpAddr) -> bool {
    use tunlion_access::Prefix;
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let local: Vec<Prefix> = PRIVATE_V4
        .iter()
        .chain(&["100.64.0.0/10", "fc00::/7"])
        .map(|s| s.parse().expect("built-in prefix"))
        .chain(tunlion_access::net::special_prefixes())
        .chain([filament_overlay::prefix_cidr(), filament_overlay::prefix_v4_cidr()].iter().map(|s| s.parse().expect("overlay prefix")))
        .collect();
    !local.iter().any(|p| p.contains(ip))
}

/// THE answer to "which routes does this device install for its exit node
/// now", for the platform `capture` names. Pure; the platforms render it
/// ([`install_plan`], [`helper_lines`], the Android VPN's [`vpn_routes`]).
///
/// - nothing live and chosen: [`ExitPlan::Idle`];
/// - Linux: `0.0.0.0/0` in the dedicated table with [`carve_outs`] thrown back
///   to main; an IPv6 exit route is not implemented there, so a v6-only exit is
///   refused and a dual one carries IPv4 only;
/// - macOS: [`split_halves`] of each family the exit serves, and for those
///   families every [`pinnable`] underlay address as a host route plus, with
///   IPv4, the [`PRIVATE_V4`] ranges; a family the exit does not serve keeps its
///   own path untouched; an exit whose own address in a captured family is
///   neither pinnable nor in a [`PRIVATE_V4`] range is refused;
/// - Android: the default routes themselves on the VPN interface, which needs
///   no bypass (the app's sockets are disallowed from the VPN);
/// - an exit over a relay link, or with no underlay address at all, is refused
///   wherever a bypass is needed: without one the tunnel routes through itself.
pub fn exit_plan(capture: Capture, i: &ExitInputs) -> ExitPlan {
    if i.defaults.is_empty() {
        return ExitPlan::Idle;
    }
    let v4 = i.defaults.iter().any(|(n, l)| is_default_route(*n, *l) && n.is_ipv4());
    let v6 = i.defaults.iter().any(|(n, l)| is_default_route(*n, *l) && n.is_ipv6());
    let exit_underlay = match capture {
        Capture::Unsupported => {
            return ExitPlan::Refused("using an exit node is not implemented on this platform yet".into());
        }
        Capture::VpnInterface => {
            return ExitPlan::Install(ExitRoutes { capture: exit_defaults(i.defaults), bypass: Vec::new() });
        }
        Capture::PolicyTable | Capture::SplitDefault => match i.exit_underlay {
            None => {
                return ExitPlan::Refused(
                    "not using the exit node over a relay link: its underlay address is unknown, so it cannot be kept off the route it offers".into(),
                )
            }
            Some([]) => return ExitPlan::Refused("not using the exit node: it has no underlay address to keep off its route".into()),
            Some(a) => a,
        },
    };
    let all: Vec<IpAddr> = exit_underlay.iter().chain(i.underlay).copied().collect();
    match capture {
        Capture::PolicyTable => {
            if !v4 {
                return ExitPlan::Refused("an IPv6 exit route is not implemented on Linux; IPv6 keeps its own path".into());
            }
            let mut capture: Vec<String> = exit_defaults(i.defaults);
            capture.retain(|c| !c.contains(':'));
            ExitPlan::Install(ExitRoutes { capture, bypass: carve_outs(&all) })
        }
        _ => {
            // The exit's own address must leave by the ordinary path: a pin,
            // or a private range kept local. One that is neither (shared
            // 100.64/10, another overlay, ULA) would be captured by the halves
            // and carry the tunnel through itself: no internet, oscillating.
            let kept = |a: &IpAddr| {
                pinnable(*a)
                    || PRIVATE_V4.iter().any(|p| p.parse::<tunlion_access::Prefix>().expect("built-in prefix").contains(*a))
            };
            if let Some(a) = exit_underlay.iter().find(|a| (if a.is_ipv4() { v4 } else { v6 }) && !kept(a)) {
                return ExitPlan::Refused(format!(
                    "not using the exit node: its address {a} cannot be kept off the route it offers"
                ));
            }
            let mut bypass: Vec<String> = all
                .iter()
                .filter(|ip| pinnable(**ip) && if ip.is_ipv4() { v4 } else { v6 })
                .map(|ip| format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }))
                .collect();
            if v4 {
                bypass.extend(PRIVATE_V4.map(String::from));
            }
            bypass.sort();
            bypass.dedup();
            ExitPlan::Install(ExitRoutes { capture: split_halves(v4, v6), bypass })
        }
    }
}

/// The network-helper requests (`utun_helper`) that install split exit
/// routes: every pin first (the escape hatch before the trap), then the
/// halves. Pure.
pub fn helper_lines(routes: &ExitRoutes) -> Vec<String> {
    let mut lines: Vec<String> = routes.bypass.iter().map(|b| format!("exit pin {b}")).collect();
    let v4 = routes.capture.iter().any(|c| !c.contains(':'));
    let v6 = routes.capture.iter().any(|c| c.contains(':'));
    let fam = match (v4, v6) {
        (true, true) => "46",
        (false, true) => "6",
        _ => "4",
    };
    if !routes.capture.is_empty() {
        lines.push(format!("exit on {fam}"));
    }
    lines
}

/// The helper request that removes every split exit route and pin.
pub const HELPER_OFF: &str = "exit off";
/// The helper request that re-pins the bypass when the original gateway
/// changed (sleep and wake, a new network).
pub const HELPER_CHECK: &str = "exit check";

/// Move installed split routes from `old` to `new` without a gap, when only
/// the bypass changed (a peer's endpoint moved): the new pins first, then the
/// stale ones go. `None` when the capture changed, which needs the full
/// teardown and install. Pure.
pub fn helper_amend(old: &ExitRoutes, new: &ExitRoutes) -> Option<Vec<String>> {
    if old.capture != new.capture {
        return None;
    }
    let mut lines: Vec<String> =
        new.bypass.iter().filter(|b| !old.bypass.contains(b)).map(|b| format!("exit pin {b}")).collect();
    lines.extend(old.bypass.iter().filter(|b| !new.bypass.contains(b)).map(|b| format!("exit unpin {b}")));
    Some(lines)
}

/// The host of one ICE server URL (`stun:`, `stuns:`, `turn:`, `turns:`),
/// with its port (3478, or 5349 for the TLS forms, when none is given). Pure.
pub fn ice_host(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.trim().split_once(':')?;
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "stun" | "turn" => 3478,
        "stuns" | "turns" => 5349,
        _ => return None,
    };
    let rest = rest.split('?').next().unwrap_or(rest);
    if let Some(v6) = rest.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = after.strip_prefix(':').map_or(Some(default_port), |p| p.parse().ok())?;
        return Some((host.to_string(), port));
    }
    match rest.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host.to_string(), port.parse().ok()?)),
        _ if !rest.is_empty() => Some((rest.to_string(), default_port)),
        _ => None,
    }
}

/// Every address this device reaches outside the overlay by name: the
/// signaling server and each STUN and TURN server in `ice_urls`, resolved now
/// (blocking: call it off the event loop).
pub fn underlay_addrs_for(server: &str, ice_urls: &[String]) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    let mut out = signaling_addrs_for(server);
    for (host, port) in ice_urls.iter().filter_map(|u| ice_host(u)) {
        if let Ok(it) = (host.as_str(), port).to_socket_addrs() {
            out.extend(it.map(|sa| sa.ip()));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Addresses of the signaling server, resolved now.
///
/// Carved out because a node that loses its path to signaling cannot
/// renegotiate, cannot be told to stop, and cannot recover by itself: exactly
/// the state where a bad exit route becomes unrecoverable rather than merely
/// wrong. Every resolved address is taken, since the host may be multi-homed and
/// which one the next connection uses is not knowable here.
pub fn signaling_addrs_for(server: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    let host = server
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string();
    if host.is_empty() {
        return Vec::new();
    }
    let with_port = if host.contains(':') {
        host
    } else {
        format!("{host}:443")
    };
    with_port
        .to_socket_addrs()
        .map(|it| it.map(|sa| sa.ip()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Linux routes for an IPv4 exit reached at `underlay`.
    fn linux(underlay: &[IpAddr]) -> ExitRoutes {
        let v4 = [("0.0.0.0".parse().unwrap(), 0)];
        let (exit, rest) = underlay.split_at(underlay.len().min(1));
        let exit: Vec<IpAddr> = if exit.is_empty() { vec!["198.51.100.1".parse().unwrap()] } else { exit.to_vec() };
        match exit_plan(Capture::PolicyTable, &ExitInputs { defaults: &v4, exit_underlay: Some(&exit), underlay: rest }) {
            ExitPlan::Install(r) => r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_vpn_interface_carries_only_the_mesh_until_an_exit_node_is_chosen() {
        let mesh = vpn_routes(&[]);
        assert_eq!(mesh, vec![filament_overlay::prefix_cidr(), filament_overlay::prefix_v4_cidr()]);
        assert!(!mesh.iter().any(|r| is_default_route(
            r.split('/').next().unwrap().parse().unwrap(),
            r.split('/').nth(1).unwrap().parse().unwrap(),
        )));
        let both = [("0.0.0.0".parse().unwrap(), 0), ("::".parse().unwrap(), 0)];
        let exit = vpn_routes(&both);
        assert!(exit.contains(&"0.0.0.0/0".to_string()));
        assert!(exit.contains(&"::/0".to_string()));
    }

    /// Exhaustive over every subset of {v4 default, v6 default, a subnet,
    /// half the v4 space}: the exit node's default routes are exactly the
    /// default routes installed through it, each family on its own.
    #[test]
    fn exit_defaults_are_exactly_the_installed_default_routes() {
        let universe: [(IpAddr, u8); 4] = [
            ("0.0.0.0".parse().unwrap(), 0),
            ("::".parse().unwrap(), 0),
            ("10.9.0.0".parse().unwrap(), 16),
            ("0.0.0.0".parse().unwrap(), 1),
        ];
        for mask in 0u32..(1 << universe.len()) {
            let installed: Vec<(IpAddr, u8)> =
                (0..universe.len()).filter(|i| mask & (1 << i) != 0).map(|i| universe[i]).collect();
            let mut want: Vec<String> = Vec::new();
            if mask & 1 != 0 {
                want.push("0.0.0.0/0".into());
            }
            if mask & 2 != 0 {
                want.push("::/0".into());
            }
            assert_eq!(exit_defaults(&installed), want, "installed {installed:?}");
            let routes = vpn_routes(&installed);
            assert_eq!(routes.len(), 2 + want.len(), "only the mesh and the installed defaults: {routes:?}");
        }
    }

    #[test]
    fn recognises_a_default_route_in_both_families() {
        assert!(is_default_route("0.0.0.0".parse().unwrap(), 0));
        assert!(is_default_route("::".parse().unwrap(), 0));
        assert!(!is_default_route("10.66.0.0".parse().unwrap(), 24));
        assert!(!is_default_route("0.0.0.0".parse().unwrap(), 1), "half the space is a network, not the exit");
    }

    /// Routing the tunnel through the tunnel is the oscillation this exists to
    /// prevent, so the peer's own address is never optional.
    #[test]
    fn the_peers_underlay_address_is_always_carved_out() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(carve_outs(&[peer]).contains(&"203.0.113.9/32".to_string()));
    }

    /// An IPv6 address cannot be routed via an IPv4 gateway, and an IPv4 default
    /// route never captures v6 traffic anyway. Including them made every install
    /// fail on any host whose signaling name has AAAA records.
    #[test]
    fn v6_addresses_are_not_carved_out_of_a_v4_default_route() {
        let v6: IpAddr = "2606:4700:3030::ac43:8e08".parse().unwrap();
        let v4: IpAddr = "203.0.113.9".parse().unwrap();
        let c = carve_outs(&[v6, v4]);
        assert!(c.contains(&"203.0.113.9/32".to_string()));
        assert!(
            !c.iter().any(|x| x.contains(':')),
            "a v6 carve-out cannot be installed via a v4 gateway"
        );
    }

    #[test]
    fn private_ranges_and_loopback_are_not_captured() {
        let c = carve_outs(&[]);
        for expected in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "192.168.0.0/16",
            "172.16.0.0/12",
        ] {
            assert!(
                c.contains(&expected.to_string()),
                "{expected} must stay local"
            );
        }
    }

    /// The difference between an exit node and a disconnected machine.
    #[test]
    fn the_default_route_goes_only_to_the_dedicated_table() {
        let plan = install_plan("tunlion0", &linux(&[]));
        let defaults: Vec<_> = plan
            .iter()
            .filter(|c| c.contains(&"0.0.0.0/0".to_string()))
            .collect();
        assert_eq!(defaults.len(), 1);
        assert!(defaults[0].contains(&"table".to_string()));
        assert!(defaults[0].contains(&EXIT_TABLE.to_string()));
        assert!(
            !plan.iter().any(|c| c.contains(&"main".to_string())),
            "nothing in this plan may touch the main table"
        );
    }

    /// A half-applied plan must fail safe: the escape hatch before the trap.
    #[test]
    fn carve_outs_are_installed_before_the_default_route() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let plan = install_plan("tunlion0", &linux(&[peer]));
        let default_at = plan
            .iter()
            .position(|c| c.contains(&"0.0.0.0/0".to_string()))
            .unwrap();
        let peer_at = plan
            .iter()
            .position(|c| c.contains(&"203.0.113.9/32".to_string()))
            .unwrap();
        assert!(peer_at < default_at);
    }

    /// Carve-outs fall through to the main table (`throw`), never `via` a
    /// gateway. The exit table is consulted BEFORE main, so a carve-out sent
    /// via the gateway took 192.168.0.0/16 there ahead of the LAN route this
    /// device was granted (192.168.1.0/24 dev tunlion0, in main) and ahead of
    /// its own connected LAN; and on a device with no default gateway a
    /// carve-out with no next hop could not be installed at all, so the exit
    /// route never came (namespace run, 2026-12-30: no "exit route active").
    #[test]
    fn carve_outs_fall_through_to_the_main_table() {
        let plan = install_plan("tunlion0", &linux(&["203.0.113.9".parse().unwrap()]));
        let carve: Vec<_> = plan.iter().filter(|c| c[0] == "route" && !c.contains(&"0.0.0.0/0".to_string())).collect();
        assert!(!carve.is_empty());
        for c in carve {
            assert_eq!(&c[..3], &["route", "replace", "throw"], "{c:?}");
            assert!(!c.contains(&"via".to_string()) && !c.contains(&"dev".to_string()), "{c:?}");
            assert!(c.ends_with(&["table".to_string(), EXIT_TABLE.to_string()]), "{c:?}");
        }
    }

    /// A rule pointing at an emptied table black-holes instead of falling
    /// through, so the rule has to go first on the way out.
    #[test]
    fn teardown_removes_the_rule_before_emptying_the_table() {
        let plan = teardown_plan();
        assert_eq!(plan[0][0], "rule");
        assert_eq!(plan[0][1], "del");
        assert_eq!(plan[1][0], "route");
        assert_eq!(plan[1][1], "flush");
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The one decision, over every platform, every subset of {v4 default,
    /// v6 default} and every shape of the exit's underlay: what is captured is
    /// exactly the families served where the platform can carry them, the
    /// exit's own public address is always kept off the route that would
    /// carry it, and nothing is installed without that.
    #[test]
    fn exit_plan_is_exact_for_every_platform() {
        let families: [&[(IpAddr, u8)]; 4] = [
            &[],
            &[(ip("0.0.0.0"), 0)],
            &[(ip("::"), 0)],
            &[(ip("0.0.0.0"), 0), (ip("::"), 0)],
        ];
        let exit_v4 = [ip("162.35.114.254")];
        let exit_v6 = [ip("2001:db8::9")];
        let both = [ip("162.35.114.254"), ip("2001:db8::9")];
        let unders: [Option<&[IpAddr]>; 5] = [None, Some(&[]), Some(&exit_v4), Some(&exit_v6), Some(&both)];
        let others = [ip("104.16.0.1"), ip("192.168.0.20"), ip("2606:4700::1"), ip("198.18.0.5")];
        for capture in [Capture::PolicyTable, Capture::SplitDefault, Capture::VpnInterface, Capture::Unsupported] {
            for defaults in families {
                for exit_underlay in unders {
                    let plan = exit_plan(capture, &ExitInputs { defaults, exit_underlay, underlay: &others });
                    let (v4, v6) = (defaults.iter().any(|d| d.0.is_ipv4()), defaults.iter().any(|d| d.0.is_ipv6()));
                    let case = format!("{capture:?} {defaults:?} {exit_underlay:?}: {plan:?}");
                    if defaults.is_empty() {
                        assert_eq!(plan, ExitPlan::Idle, "{case}");
                        continue;
                    }
                    let routes = match (&plan, capture) {
                        (ExitPlan::Refused(_), Capture::Unsupported) => continue,
                        (ExitPlan::Refused(_), _) if capture != Capture::VpnInterface && exit_underlay.map_or(true, |u| u.is_empty()) => continue,
                        (ExitPlan::Refused(_), Capture::PolicyTable) if !v4 => continue,
                        (ExitPlan::Install(r), _) => r.clone(),
                        _ => panic!("unexpected {case}"),
                    };
                    assert_ne!(capture, Capture::Unsupported, "{case}");
                    let halves = split_halves(v4, v6);
                    match capture {
                        Capture::VpnInterface => {
                            assert_eq!(routes.capture, exit_defaults(defaults), "{case}");
                            assert!(routes.bypass.is_empty(), "{case}");
                        }
                        Capture::PolicyTable => {
                            assert_eq!(routes.capture.len(), 1, "{case}");
                            assert!(is_default_route(ip("0.0.0.0"), 0) && routes.capture[0].starts_with("0.0.0.0/"), "{case}");
                            for a in exit_underlay.unwrap().iter().chain(&others).filter(|a| a.is_ipv4()) {
                                assert!(routes.bypass.contains(&format!("{a}/32")), "{a} not thrown: {case}");
                            }
                        }
                        Capture::SplitDefault => {
                            assert_eq!(routes.capture, halves, "{case}");
                            for a in exit_underlay.unwrap().iter().chain(&others) {
                                let pinned = routes.bypass.contains(&format!("{a}/{}", if a.is_ipv4() { 32 } else { 128 }));
                                let family = if a.is_ipv4() { v4 } else { v6 };
                                assert_eq!(pinned, pinnable(*a) && family, "{a}: {case}");
                            }
                            for p in PRIVATE_V4 {
                                assert_eq!(routes.bypass.contains(&p.to_string()), v4, "{case}");
                            }
                            assert!(!routes.bypass.iter().any(|b| b.starts_with("198.18.")), "the overlay is never pinned: {case}");
                        }
                        Capture::Unsupported => unreachable!(),
                    }
                }
            }
        }
    }

    /// The exit peer's public address must leave by the original gateway
    /// whatever else is in the plan: a split route that captured it would carry
    /// the tunnel through itself.
    #[test]
    fn a_split_exit_always_pins_the_exit_itself() {
        let defaults = [(ip("0.0.0.0"), 0)];
        let exit = [ip("162.35.114.254")];
        let ExitPlan::Install(r) = exit_plan(Capture::SplitDefault, &ExitInputs { defaults: &defaults, exit_underlay: Some(&exit), underlay: &[] }) else {
            panic!("not installed")
        };
        let lines = helper_lines(&r);
        let pin = lines.iter().position(|l| l == "exit pin 162.35.114.254/32").expect("the exit is pinned");
        let on = lines.iter().position(|l| l == "exit on 4").expect("the halves go on");
        assert!(pin < on, "pins first: {lines:?}");
        assert_eq!(on, lines.len() - 1, "{lines:?}");
    }

    /// Every line the daemon sends parses as the helper's request.
    #[test]
    fn helper_lines_are_helper_requests() {
        let r = ExitRoutes {
            capture: split_halves(true, true),
            bypass: vec!["10.0.0.0/8".into(), "162.35.114.254/32".into(), "2001:db8::9/128".into()],
        };
        let mut all = helper_lines(&r);
        all.extend([HELPER_OFF.to_string(), HELPER_CHECK.to_string()]);
        all.extend(helper_amend(&r, &ExitRoutes { capture: r.capture.clone(), bypass: vec!["104.16.0.1/32".into()] }).unwrap());
        for line in &all {
            assert!(
                matches!(crate::l3::tun::utun_helper::parse(line), Ok(crate::l3::tun::utun_helper::Request::Exit(_))),
                "{line}"
            );
        }
        assert!(all.contains(&"exit on 46".to_string()));
    }

    /// A moved endpoint changes the pins without taking the exit down; a
    /// changed capture needs the full teardown.
    #[test]
    fn an_amend_moves_pins_new_first() {
        let old = ExitRoutes { capture: split_halves(true, false), bypass: vec!["1.1.1.1/32".into(), "2.2.2.2/32".into()] };
        let new = ExitRoutes { capture: old.capture.clone(), bypass: vec!["2.2.2.2/32".into(), "3.3.3.3/32".into()] };
        assert_eq!(helper_amend(&old, &new).unwrap(), vec!["exit pin 3.3.3.3/32", "exit unpin 1.1.1.1/32"]);
        assert_eq!(helper_amend(&old, &old).unwrap(), Vec::<String>::new());
        let wider = ExitRoutes { capture: split_halves(true, true), ..new };
        assert_eq!(helper_amend(&old, &wider), None);
    }

    #[test]
    fn only_public_unicast_is_pinned() {
        for a in ["162.35.114.254", "104.16.0.1", "2606:4700::1"] {
            assert!(pinnable(ip(a)), "{a}");
        }
        for a in ["192.168.0.1", "10.1.2.3", "172.20.0.1", "100.100.1.1", "127.0.0.1", "169.254.1.1", "198.18.0.5", "fdf1:1af7:c30d::1", "fe80::1", "::1", "0.0.0.0", "224.0.0.1"] {
            assert!(!pinnable(ip(a)), "{a}");
        }
    }

    #[test]
    fn ice_hosts_are_read_from_every_url_form() {
        assert_eq!(ice_host("stun:stun.l.google.com:19302"), Some(("stun.l.google.com".into(), 19302)));
        assert_eq!(ice_host("turn:turn.example.net?transport=tcp"), Some(("turn.example.net".into(), 3478)));
        assert_eq!(ice_host("turns:turn.example.net:443?transport=tcp"), Some(("turn.example.net".into(), 443)));
        assert_eq!(ice_host("turn:[2001:db8::1]:3478"), Some(("2001:db8::1".into(), 3478)));
        assert_eq!(ice_host("turn:198.51.100.7"), Some(("198.51.100.7".into(), 3478)));
        assert_eq!(ice_host("https://example.net"), None);
        assert_eq!(ice_host("stun:"), None);
    }

    /// An exit reached at an address the split routes would capture and no
    /// pin can keep out (shared space, another overlay, ULA) is refused,
    /// never installed to oscillate; one on the LAN is kept local by the
    /// private ranges; an address of a family the exit does not carry is
    /// not in the way.
    #[test]
    fn a_split_exit_refuses_an_exit_address_it_cannot_keep_out() {
        let v4 = [(ip("0.0.0.0"), 0)];
        let both = [(ip("0.0.0.0"), 0), (ip("::"), 0)];
        let plan = |defaults: &[(IpAddr, u8)], exit: &[IpAddr]| {
            exit_plan(Capture::SplitDefault, &ExitInputs { defaults, exit_underlay: Some(exit), underlay: &[] })
        };
        for bad in ["100.100.7.1", "198.18.0.9", "127.0.0.1", "169.254.3.3"] {
            assert!(matches!(plan(&v4, &[ip(bad)]), ExitPlan::Refused(w) if w.contains(bad)), "{bad}");
            assert!(matches!(plan(&v4, &[ip("162.35.114.254"), ip(bad)]), ExitPlan::Refused(_)), "{bad} beside a public one");
        }
        assert!(matches!(plan(&both, &[ip("fd00::5")]), ExitPlan::Refused(_)), "ULA under ::/1");
        assert!(matches!(plan(&v4, &[ip("fd00::5"), ip("162.35.114.254")]), ExitPlan::Install(_)), "v6 is not captured");
        let ExitPlan::Install(r) = plan(&v4, &[ip("192.168.0.5")]) else { panic!("a LAN exit") };
        assert!(r.bypass.contains(&"192.168.0.0/16".to_string()));
        // Linux throws every v4 address as a /32, so its plan is not refused.
        assert!(matches!(
            exit_plan(Capture::PolicyTable, &ExitInputs { defaults: &v4, exit_underlay: Some(&[ip("100.100.7.1")]), underlay: &[] }),
            ExitPlan::Install(_)
        ));
    }
}
