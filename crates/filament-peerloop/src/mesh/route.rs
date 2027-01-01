//! The one decision about a subnet route a peer advertised: install it on this
//! device, through that peer, or refuse it and say why.
//!
//! A prefix is a claim about what someone can reach. Unlike an overlay address
//! it does not derive from the advertiser's key, so the advertisement alone
//! proves nothing, however well it is signed. What proves it is the OWNER: a
//! grant `route:<cidr>` on the router, for this device, signed with an owner
//! credential ([`tunlion_access::Engine::route_prefix_rank`]). The router's own
//! device signature does not count, because it is the claimant. No grant, no
//! route; there is no receiver-side setting that adds or removes trust.
//!
//! Two guardrails stand even with a grant:
//! - an EXIT route (`0.0.0.0/0` or `::/0`) captures everything this device
//!   sends, so it needs a grant signed at rank 2 or more (a passkey or Touch
//!   ID, or the phrase), never the rank-1 owner key held in a file;
//! - a route that overlaps a network this device is directly connected to (its
//!   own LAN, the overlay itself) or a reserved range (loopback, link-local,
//!   multicast) is refused: equal or more specific, it would send traffic meant
//!   for the printer next to you through a remote router (a hijack of the local
//!   network); less specific, it makes the addresses both networks use
//!   ambiguous, so half of it silently does not work. An exit route is exempt:
//!   it is the least specific route there is, every connected route beats it,
//!   and `exit_route` carves the private ranges out of it.
//!
//! The caller verifies the announce and its channel binding first
//! (`Announce::verify_routes`), and applies the result as a full restatement:
//! an empty `accepted` is a withdrawal.

use tunlion_access::Prefix;

// Prefix parsing is an access input, built with or without `mesh`: the route
// decision here and the route grant check (`access_gate::route_rank_in`) read
// a CIDR through the one function.
use crate::access_gate::parse_prefix;

/// Why a prefix is not installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteRefusal {
    /// Not a prefix (`ADDRESS/LENGTH` with the length in range).
    Malformed,
    /// No live owner-signed grant `route:<cidr>` on the router, for this
    /// device, contains it.
    NotGranted,
    /// An exit route whose best grant is signed below rank 2.
    ExitBelowRank2 { rank: u8 },
    /// It overlaps this network, which this device is directly connected to.
    OverlapsConnected(Prefix),
    /// It overlaps a range that is never routed (loopback, link-local,
    /// multicast, the unspecified or limited-broadcast address).
    Reserved(Prefix),
    /// Granted and sound, but this device's overlay runs in userspace: no
    /// kernel route can carry it here (`RouteFacts::kernel_routes`).
    NoKernelRoute,
}

impl RouteRefusal {
    /// What the person reads: the prefix, the router, and why.
    pub fn words(&self, cidr: &str, via: &str) -> String {
        match self {
            RouteRefusal::Malformed => format!("route '{cidr}' from {via} refused: it is not a prefix"),
            RouteRefusal::NotGranted => format!(
                "route {cidr} via {via} not installed: no owner grant of route:{cidr} on {via} names this device"
            ),
            RouteRefusal::ExitBelowRank2 { rank } => format!(
                "exit route {cidr} via {via} refused: its grant is signed at rank {rank}, and an exit route needs a passkey, Touch ID or the recovery phrase (rank 2)"
            ),
            RouteRefusal::OverlapsConnected(net) => format!(
                "route {cidr} via {via} refused: it overlaps {net}, a network this device is on, so it would send traffic for this device's own network through {via}"
            ),
            RouteRefusal::Reserved(net) => {
                format!("route {cidr} via {via} refused: it overlaps {net}, which is never routed")
            }
            RouteRefusal::NoKernelRoute => format!(
                "route {cidr} via {via} not installed: this device runs without the kernel overlay, so no route can carry it here"
            ),
        }
    }

    /// Worth telling the person, rather than only the debug log: an ungranted
    /// prefix is the normal state of every advertisement nobody asked for.
    pub fn is_notable(&self) -> bool {
        !matches!(self, RouteRefusal::NotGranted)
    }
}

/// The facts the decision needs besides the prefix, all read by the caller.
#[derive(Clone, Copy, Debug)]
pub struct RouteFacts<'a> {
    /// The highest rank of the owner credentials signing a live route grant
    /// on the router, for this device, that contains the prefix; 0 for none
    /// ([`tunlion_access::Engine::route_prefix_rank`]).
    pub rank: u8,
    /// The networks this device is directly connected to: its interfaces'
    /// subnets, both families, the overlay's own included.
    pub connected: &'a [Prefix],
    /// This device installs routes in the kernel (the kernel TUN, or the
    /// phone's VPN interface): false on the userspace overlay
    /// (`MeshTunnel::is_userspace`), where no route is ever installed, so
    /// none is accepted and the clients say why (`unusable_exits`).
    pub kernel_routes: bool,
}

/// Do two prefixes share any address? Family-aware.
pub fn overlaps(a: &Prefix, b: &Prefix) -> bool {
    a.contains(b.addr) || b.contains(a.addr)
}

/// THE decision: install `cidr` via the peer that advertised it, or refuse.
/// Nothing else decides whether a subnet route is installed.
pub fn decide_route(cidr: &str, facts: &RouteFacts<'_>) -> Result<Prefix, RouteRefusal> {
    let p = parse_prefix(cidr).ok_or(RouteRefusal::Malformed)?;
    if facts.rank == 0 {
        return Err(RouteRefusal::NotGranted);
    }
    // The one rank rule (`net::min_route_rank`), which the overlay admission
    // a route grant gives reads too: only an exit asks more than any owner rank.
    if facts.rank < tunlion_access::net::min_route_rank(&p) {
        return Err(RouteRefusal::ExitBelowRank2 { rank: facts.rank });
    }
    if p.is_exit() {
        return if facts.kernel_routes { Ok(p) } else { Err(RouteRefusal::NoKernelRoute) };
    }
    if let Some(net) = tunlion_access::net::special_prefixes().iter().find(|r| overlaps(&p, r)) {
        return Err(RouteRefusal::Reserved(*net));
    }
    if let Some(net) = facts.connected.iter().find(|c| overlaps(&p, c)) {
        return Err(RouteRefusal::OverlapsConnected(*net));
    }
    if !facts.kernel_routes {
        return Err(RouteRefusal::NoKernelRoute);
    }
    Ok(p)
}

/// Is `p` inside one of `networks` (equal or more specific)?
pub fn on_network(p: &Prefix, networks: &[Prefix]) -> bool {
    networks.iter().any(|n| n.len <= p.len && n.contains(p.addr))
}

/// Why a device cannot forward for peers. Its code travels signed in the
/// device's announce (`Facts::cannot_forward`), so a device granted an exit
/// through it says why the exit is not usable; every client words it with
/// `api_types::exit_unusable_words`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardBlock {
    /// A Linux device on the userspace overlay: no kernel route to forward
    /// from.
    Userspace,
    /// Not Linux: forwarding is built for Linux only.
    Platform,
}

impl ForwardBlock {
    pub const ALL: [ForwardBlock; 2] = [ForwardBlock::Userspace, ForwardBlock::Platform];

    /// The code its announce carries.
    pub fn code(self) -> &'static str {
        match self {
            ForwardBlock::Userspace => "userspace",
            ForwardBlock::Platform => "platform",
        }
    }

    /// The same block said of THIS device (the one granted the exit), in an
    /// unusable row: its code after [`HERE`].
    pub fn here_code(self) -> String {
        format!("{HERE}{}", self.code())
    }
}

/// The prefix of an unusable row's reason that is this device's own, not
/// the router's ([`ForwardBlock::here_code`]).
pub const HERE: &str = "here-";

/// What the router side of an exit grant says when the router advertises
/// nothing that grant names: the router is linked and forwards, but is not
/// serving it now (the grant not yet judged there).
pub const NOT_SERVING: &str = "not-serving";

/// THE answer to "can this device forward for peers, and if not why": Linux,
/// with the kernel TUN (a userspace overlay has no kernel route to forward
/// from; macOS and Windows forwarding is not built). Pure.
pub fn forward_block(userspace: bool) -> Option<ForwardBlock> {
    if !cfg!(target_os = "linux") {
        Some(ForwardBlock::Platform)
    } else if userspace {
        Some(ForwardBlock::Userspace)
    } else {
        None
    }
}

/// Can this device forward for peers ([`forward_block`] is none). The one
/// answer the serve decision, the facts a device announces and the CLI's own
/// pick list read. Pure.
pub fn can_forward(userspace: bool) -> bool {
    forward_block(userspace).is_none()
}

/// A router an owner grant names this device's exit through, that this
/// device cannot use: its name and why ([`ForwardBlock::code`] from its
/// signed facts, or [`NOT_SERVING`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnusableExit {
    pub router: String,
    pub why: String,
}

/// THE answer to "which exit nodes are granted to this device but cannot
/// carry it", from each linked router: its name, the owner rank behind an
/// exit route through it to this device (either family), whether it
/// advertises an exit route, and its signed facts. Granted (rank at least
/// `EXIT_MIN_RANK`) and advertising none: unusable, with the router's own
/// reason. Sorted by router, each once. Pure.
///
/// `here`: why THIS device cannot install an exit route at all (its overlay
/// runs in userspace: [`RouteRefusal::NoKernelRoute`]); then every granted
/// exit is unusable for that reason ([`ForwardBlock::here_code`]), whatever
/// the router says.
pub fn unusable_exits<'a>(
    routers: impl IntoIterator<Item = (&'a str, u8, bool, &'a filament_overlay::Facts)>,
    here: Option<ForwardBlock>,
) -> Vec<UnusableExit> {
    let mut out: Vec<UnusableExit> = routers
        .into_iter()
        .filter(|(_, rank, advertises, _)| *rank >= tunlion_access::net::EXIT_MIN_RANK && (here.is_some() || !*advertises))
        .map(|(router, _, _, facts)| UnusableExit {
            router: router.to_string(),
            why: match here {
                Some(b) => b.here_code(),
                None => facts.cannot_forward.clone().unwrap_or_else(|| NOT_SERVING.to_string()),
            },
        })
        .collect();
    out.sort_by(|a, b| a.router.cmp(&b.router));
    out.dedup_by(|a, b| a.router == b.router);
    out
}

/// THE router's decision: which prefixes this device serves (forwards for
/// peers, and advertises, so receivers judge them with [`decide_route`]).
/// `granted`: the prefixes live owner-signed route grants name this device
/// the router for. A prefix is served only when this device can forward
/// (`forwards`: a Linux kernel TUN) and, unless it is an exit route, lies
/// inside a network the device is on (`networks`): a grant for a network the
/// router is not on would advertise a route nothing behind it answers.
/// Normalized, sorted, each once. Pure.
pub fn served_prefixes(granted: &[Prefix], networks: &[Prefix], forwards: bool) -> Vec<String> {
    if !forwards {
        return Vec::new();
    }
    let mut out: Vec<String> =
        granted.iter().filter(|p| p.is_exit() || on_network(p, networks)).map(|p| p.to_string()).collect();
    out.sort();
    out.dedup();
    out
}

/// What a node's announce carries about routing (`L3::set_served`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Served {
    /// The prefixes it serves ([`served_prefixes`]).
    pub routes: Vec<String>,
    /// The networks it is on and whether it can forward.
    pub facts: filament_overlay::Facts,
}

/// The routers whose exit route is accepted on this device, the one chosen
/// ([`exit_choice`]), and the one in use: the chosen one only while its
/// routes are installed in the routing table (`l3::exit_in_use`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exits {
    pub allowed: Vec<String>,
    pub chosen: Option<String>,
    pub in_use: Option<String>,
}

/// Which exit node this device wants (the `exit-node` setting).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ExitPref {
    /// Unset: the router an exit grant names is in use.
    #[default]
    Granted,
    /// `none`: no exit node, whatever is granted.
    Off,
    /// One router by name, among those granted.
    Router(String),
}

impl ExitPref {
    /// The value [`ExitPref::parse`] reads back as `self`.
    pub fn value(&self) -> String {
        match self {
            ExitPref::Granted => "granted".into(),
            ExitPref::Off => "none".into(),
            ExitPref::Router(r) => r.clone(),
        }
    }

    /// The setting's value: `granted` (the default), unset or empty is
    /// [`ExitPref::Granted`], `none`
    /// is [`ExitPref::Off`], anything else names a router. Pure.
    pub fn parse(value: Option<&str>) -> ExitPref {
        match value.map(str::trim) {
            None | Some("") => ExitPref::Granted,
            Some(v) if v.eq_ignore_ascii_case("granted") => ExitPref::Granted,
            Some(v) if v.eq_ignore_ascii_case("none") => ExitPref::Off,
            Some(v) => ExitPref::Router(v.to_string()),
        }
    }
}

/// THE exit choice: which router carries this device's internet traffic.
/// `allowed`: the routers whose exit route [`decide_route`] installed (each
/// one an owner grant at rank 2). Unset, the one granted router is in use;
/// with several granted and none named, none is, because picking one would
/// be arbitrary (the grant flow replaces an exit grant rather than adding a
/// second). A named router not granted is no exit node. Pure.
pub fn exit_choice(pref: &ExitPref, allowed: &[String]) -> Option<String> {
    match pref {
        ExitPref::Off => None,
        ExitPref::Router(r) => allowed.iter().find(|a| *a == r).cloned(),
        ExitPref::Granted => match allowed {
            [one] => Some(one.clone()),
            _ => None,
        },
    }
}

/// The networks this host is directly connected to: every interface's
/// subnet, both families, as network prefixes (host bits cleared), the
/// overlay's own and loopback's included. A subnet route that overlaps one
/// is refused (`mesh::route::decide_route`). Enumerated live.
#[cfg(unix)]
pub fn connected_prefixes() -> Vec<Prefix> {
    fn len_of(mask: &[u8]) -> u8 {
        mask.iter().map(|b| b.count_ones() as u8).sum()
    }
    let mut out: Vec<Prefix> = Vec::new();
    // SAFETY: getifaddrs hands back a linked list we only read and then free
    // with freeifaddrs; every pointer is checked for null before use.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut p = ifap;
        while !p.is_null() {
            let ifa = &*p;
            if !ifa.ifa_addr.is_null() && !ifa.ifa_netmask.is_null() {
                let found = match i32::from((*ifa.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let a = (*(ifa.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr.to_ne_bytes();
                        let m = (*(ifa.ifa_netmask as *const libc::sockaddr_in)).sin_addr.s_addr.to_ne_bytes();
                        Some((std::net::IpAddr::V4(std::net::Ipv4Addr::from(a)), len_of(&m)))
                    }
                    libc::AF_INET6 => {
                        let a = (*(ifa.ifa_addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr;
                        let m = (*(ifa.ifa_netmask as *const libc::sockaddr_in6)).sin6_addr.s6_addr;
                        Some((std::net::IpAddr::V6(std::net::Ipv6Addr::from(a)), len_of(&m)))
                    }
                    _ => None,
                };
                if let Some(n) = found.and_then(|(a, l)| parse_prefix(&format!("{a}/{l}"))) {
                    if !out.contains(&n) {
                        out.push(n);
                    }
                }
            }
            p = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

/// Without enumeration nothing is known to be connected: the reserved
/// ranges are still refused, and so is every route without a grant.
#[cfg(not(unix))]
pub fn connected_prefixes() -> Vec<Prefix> {
    Vec::new()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteAcceptance {
    /// The prefixes to install, normalized, each once, in advertisement order.
    /// Empty is a withdrawal: the caller still restates the peer's set.
    pub accepted: Vec<String>,
    /// Every advertised prefix not installed, with why.
    pub refused: Vec<(String, RouteRefusal)>,
}

/// [`decide_route`] for every prefix one peer advertised. `ranks[i]` is the
/// owner rank behind `advertised[i]` (a missing rank is 0: not granted).
pub fn accept_advertised(advertised: &[String], ranks: &[u8], connected: &[Prefix], kernel_routes: bool) -> RouteAcceptance {
    let mut out = RouteAcceptance { accepted: Vec::new(), refused: Vec::new() };
    for (i, cidr) in advertised.iter().enumerate() {
        let rank = ranks.get(i).copied().unwrap_or(0);
        match decide_route(cidr, &RouteFacts { rank, connected, kernel_routes }) {
            Ok(p) => {
                let s = p.to_string();
                if !out.accepted.contains(&s) {
                    out.accepted.push(s);
                }
            }
            Err(why) => out.refused.push((cidr.clone(), why)),
        }
    }
    out
}

/// What one router's decision changed, in the order the person reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteNews {
    /// The set installed via the router is now this (non-empty).
    Installed(Vec<String>),
    /// Everything installed via the router is gone; these were.
    Withdrawn(Vec<String>),
    /// A refusal worth reading ([`RouteRefusal::is_notable`]) that the last
    /// decision did not hold.
    Refused(String, RouteRefusal),
}

/// What changed from `before` to `now` for one router. A refusal is news
/// when it is new, whether or not the installed set moved: a grant that
/// lands on an overlap installs nothing, and the person must still learn
/// why. The same decision again is no news. Pure.
pub fn route_news(before: &RouteAcceptance, now: &RouteAcceptance) -> Vec<RouteNews> {
    let mut out = Vec::new();
    if now.accepted != before.accepted {
        if now.accepted.is_empty() {
            out.push(RouteNews::Withdrawn(before.accepted.clone()));
        } else {
            out.push(RouteNews::Installed(now.accepted.clone()));
        }
    }
    for (cidr, why) in &now.refused {
        if why.is_notable() && !before.refused.iter().any(|(c, w)| c == cidr && w == why) {
            out.push(RouteNews::Refused(cidr.clone(), *why));
        }
    }
    out
}

/// What one verified peer advertises (its signed announce), and the last
/// decision about it.
#[derive(Clone, Debug)]
pub struct RouteClaim<T: ?Sized> {
    /// The advertiser's device key (its announce key).
    pub via: [u8; 32],
    /// Its name, for what the person reads.
    pub who: String,
    pub advertised: Vec<String>,
    /// The link the announce arrived on, never owned here: the link's own
    /// teardown (`conn::close_dropped_link`) is the one release of its
    /// transport and socket, on every path that retires it. A claim whose
    /// link is gone is dropped by the next [`RouteBook::judge`].
    transport: std::sync::Weak<T>,
    /// The last decision: what is installed, and what was refused and why.
    pub last: RouteAcceptance,
    /// Made by a path that decided nothing (a cached announce replayed when
    /// the channel became ready): judged at the next [`RouteBook::judge`]
    /// whatever its basis.
    due: bool,
    /// What the peer says about itself (its signed announce): the networks
    /// it is on and whether it can forward. For the owner choosing a router;
    /// never part of the decision.
    pub facts: filament_overlay::Facts,
}

/// What every claim was last judged against besides the claim itself: the
/// access store's revision, this device's own networks, and the half-minute
/// (a grant's end passes without a new revision).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteBasis {
    pub revision: u64,
    pub connected: Vec<Prefix>,
    /// [`RouteFacts::kernel_routes`].
    pub kernel_routes: bool,
    pub epoch: u64,
}

/// One decision that changed something for a router: the set to install
/// (`None`: unchanged) and what the person reads.
#[derive(Clone, Debug)]
pub struct RouteChange<T: ?Sized> {
    pub pid: String,
    pub who: String,
    pub transport: std::sync::Arc<T>,
    pub install: Option<Vec<String>>,
    pub news: Vec<RouteNews>,
}

/// Every verified peer's advertisement on this device and its last
/// decision. EVERY path that verifies an announce enters it here, so no
/// verified router goes undecided: a router whose announce was decided where
/// it arrived ([`RouteBook::decided`]), and one whose cached announce was
/// replayed when its channel became ready ([`RouteBook::claim`]).
///
/// The book never owns a link's transport (`RouteClaim::transport` is weak):
/// a link retired on any path, the heartbeat's Down repair included, which
/// leaves the peer's verified announce in place, is released by its own
/// teardown and not held open here until the peer is next judged.
#[derive(Debug)]
pub struct RouteBook<T: ?Sized> {
    claims: std::collections::HashMap<String, RouteClaim<T>>,
    basis: Option<RouteBasis>,
}

impl<T: ?Sized> Default for RouteBook<T> {
    fn default() -> Self {
        RouteBook { claims: Default::default(), basis: None }
    }
}

impl<T: ?Sized> RouteBook<T> {
    /// A verified announce no decision has seen yet.
    pub fn claim(&mut self, pid: &str, via: [u8; 32], who: &str, advertised: Vec<String>, transport: &std::sync::Arc<T>) {
        let last = self.claims.get(pid).map(|c| c.last.clone()).unwrap_or_default();
        let who = who.to_string();
        let transport = std::sync::Arc::downgrade(transport);
        let facts = self.claims.get(pid).map(|c| c.facts.clone()).unwrap_or_default();
        self.claims.insert(pid.to_string(), RouteClaim { via, who, advertised, transport, last, due: true, facts });
    }

    /// The peer's verified [`filament_overlay::Facts`] from the same announce.
    pub fn note_facts(&mut self, pid: &str, facts: filament_overlay::Facts) {
        if let Some(c) = self.claims.get_mut(pid) {
            c.facts = facts;
        }
    }

    /// A verified announce decided where it arrived: what changed for the
    /// person since the last decision about this peer.
    pub fn decided(
        &mut self,
        pid: &str,
        via: [u8; 32],
        who: &str,
        advertised: Vec<String>,
        transport: &std::sync::Arc<T>,
        acceptance: RouteAcceptance,
    ) -> Vec<RouteNews> {
        let news = route_news(&self.claims.get(pid).map(|c| c.last.clone()).unwrap_or_default(), &acceptance);
        let who = who.to_string();
        let transport = std::sync::Arc::downgrade(transport);
        let facts = self.claims.get(pid).map(|c| c.facts.clone()).unwrap_or_default();
        self.claims.insert(pid.to_string(), RouteClaim { via, who, advertised, transport, last: acceptance, due: false, facts });
        news
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    /// The claims whose link is still held by its owner.
    pub fn claims(&self) -> impl Iterator<Item = &RouteClaim<T>> {
        self.entries().map(|(_, c)| c)
    }

    /// [`RouteBook::claims`] with the link each arrived on.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &RouteClaim<T>)> {
        self.claims.iter().filter(|(_, c)| c.transport.strong_count() > 0).map(|(p, c)| (p.as_str(), c))
    }

    /// Judge again: every claim when the basis moved, else only the claims no
    /// decision has seen. `keep`: the peer is still verified (others are
    /// dropped, as is a claim whose link is gone). `rank`: the owner rank
    /// behind `cidr` via `via`.
    pub fn judge(
        &mut self,
        basis: RouteBasis,
        keep: impl Fn(&str) -> bool,
        rank: impl Fn(&[u8; 32], &str) -> u8,
    ) -> Vec<RouteChange<T>> {
        self.claims.retain(|pid, c| keep(pid) && c.transport.strong_count() > 0);
        let all = self.basis.as_ref() != Some(&basis);
        let mut out = Vec::new();
        for (pid, c) in self.claims.iter_mut() {
            if !all && !c.due {
                continue;
            }
            let Some(transport) = c.transport.upgrade() else { continue };
            c.due = false;
            let ranks: Vec<u8> = c.advertised.iter().map(|x| rank(&c.via, x)).collect();
            let acceptance = accept_advertised(&c.advertised, &ranks, &basis.connected, basis.kernel_routes);
            let news = route_news(&c.last, &acceptance);
            let moved = acceptance.accepted != c.last.accepted;
            c.last = acceptance;
            if moved || !news.is_empty() {
                out.push(RouteChange {
                    pid: pid.clone(),
                    who: c.who.clone(),
                    transport,
                    install: moved.then(|| c.last.accepted.clone()),
                    news,
                });
            }
        }
        self.basis = Some(basis);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn pf(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    /// An independent oracle: prefixes as closed integer ranges, written
    /// without `Prefix::contains`, so the guard below compares two
    /// implementations rather than one with itself.
    fn range(cidr: &str) -> Option<(bool, u128, u128, u8)> {
        let (a, l) = cidr.split_once('/')?;
        let ip: IpAddr = a.trim().parse().ok()?;
        let len: u32 = l.trim().parse().ok()?;
        let (v6, bits, width) = match ip {
            IpAddr::V4(x) => (false, u128::from(u32::from(x)), 32u32),
            IpAddr::V6(x) => (true, u128::from(x), 128u32),
        };
        if len > width {
            return None;
        }
        let free = width - len;
        let host = if free == 128 { u128::MAX } else { (1u128 << free) - 1 };
        let lo = bits & !host;
        Some((v6, lo, lo | host, len as u8))
    }

    fn oracle_overlap(a: &str, b: &str) -> bool {
        match (range(a), range(b)) {
            (Some((fa, la, ha, _)), Some((fb, lb, hb, _))) => fa == fb && la <= hb && lb <= ha,
            _ => false,
        }
    }

    const RESERVED: [&str; 9] = [
        "127.0.0.0/8",
        "::1/128",
        "0.0.0.0/32",
        "::/128",
        "169.254.0.0/16",
        "fe80::/10",
        "224.0.0.0/4",
        "ff00::/8",
        "255.255.255.255/32",
    ];

    /// What the decision must be, stated from the rules alone.
    fn oracle(cidr: &str, rank: u8, connected: &[&str], kernel: bool) -> Result<(), &'static str> {
        let Some((_, _, _, len)) = range(cidr) else { return Err("malformed") };
        if rank == 0 {
            return Err("not granted");
        }
        if len == 0 && rank < 2 {
            return Err("exit below rank 2");
        }
        if len != 0 && RESERVED.iter().any(|r| oracle_overlap(cidr, r)) {
            return Err("reserved");
        }
        if len != 0 && connected.iter().any(|c| oracle_overlap(cidr, c)) {
            return Err("overlaps connected");
        }
        if !kernel {
            return Err("no kernel route");
        }
        Ok(())
    }

    fn kind(r: &Result<Prefix, RouteRefusal>) -> Result<(), &'static str> {
        match r {
            Ok(_) => Ok(()),
            Err(RouteRefusal::Malformed) => Err("malformed"),
            Err(RouteRefusal::NotGranted) => Err("not granted"),
            Err(RouteRefusal::ExitBelowRank2 { .. }) => Err("exit below rank 2"),
            Err(RouteRefusal::Reserved(_)) => Err("reserved"),
            Err(RouteRefusal::OverlapsConnected(_)) => Err("overlaps connected"),
            Err(RouteRefusal::NoKernelRoute) => Err("no kernel route"),
        }
    }

    /// THE GUARD: every prefix shape x every rank x every connected set, the
    /// decision equals the rules. Install exactly when there is an owner
    /// grant, an exit route only at rank 2 or more, a non-exit route only
    /// when it touches neither this device's own networks nor a reserved
    /// range, and either only on a device that installs kernel routes.
    #[test]
    fn the_decision_is_the_rules_for_every_combination() {
        let prefixes = [
            // the LAN behind the router, and shapes around it
            "192.168.1.0/24",
            "192.168.1.5/24",
            "192.168.1.128/25",
            "192.168.1.7/32",
            "192.168.0.0/16",
            "192.168.2.0/24",
            "10.66.0.0/24",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "0.0.0.0/1",
            "128.0.0.0/1",
            // exits
            "0.0.0.0/0",
            "::/0",
            // IPv6
            "fd00:1::/64",
            "fd00:2::/48",
            "2001:db8::/32",
            // reserved
            "127.0.0.0/8",
            "169.254.1.0/24",
            "224.0.0.0/8",
            "fe80::/64",
            "ff02::/16",
            // malformed
            "",
            "192.168.1.0",
            "192.168.1.0/33",
            "::/129",
            "nonsense/8",
            "192.168.1.0/-1",
        ];
        let connected_sets: [&[&str]; 5] = [
            &[],
            &["192.168.1.0/24"],
            &["192.168.1.0/24", "fd00:1::/64"],
            &["10.66.0.0/16", "198.18.0.0/15"],
            &["192.168.1.128/26"],
        ];
        let mut cases = 0;
        let mut installed = 0;
        for cidr in prefixes {
            for rank in 0..=3u8 {
                for set in connected_sets {
                    for kernel_routes in [true, false] {
                        let connected: Vec<Prefix> = set.iter().map(|c| pf(c)).collect();
                        let got = decide_route(cidr, &RouteFacts { rank, connected: &connected, kernel_routes });
                        let want = oracle(cidr, rank, set, kernel_routes);
                        assert_eq!(kind(&got), want, "{cidr} rank {rank} connected {set:?} kernel {kernel_routes}");
                        cases += 1;
                        installed += usize::from(got.is_ok());
                    }
                }
            }
        }
        assert_eq!(cases, 27 * 4 * 5 * 2);
        assert!(installed > 0 && installed < cases, "both answers occur ({installed} of {cases})");
    }

    #[test]
    fn no_grant_no_route_whatever_else_holds() {
        for cidr in ["192.168.1.0/24", "0.0.0.0/0", "::/0", "10.0.0.0/8"] {
            assert_eq!(decide_route(cidr, &RouteFacts { rank: 0, connected: &[], kernel_routes: true }), Err(RouteRefusal::NotGranted), "{cidr}");
        }
    }

    #[test]
    fn an_exit_route_needs_rank_two() {
        let f = |rank| decide_route("0.0.0.0/0", &RouteFacts { rank, connected: &[pf("192.168.1.0/24")], kernel_routes: true });
        assert_eq!(f(1), Err(RouteRefusal::ExitBelowRank2 { rank: 1 }), "the owner key in a file is not enough");
        assert_eq!(f(2), Ok(pf("0.0.0.0/0")), "a passkey or Touch ID is");
        assert_eq!(f(3), Ok(pf("0.0.0.0/0")), "so is the phrase");
        assert_eq!(decide_route("::/0", &RouteFacts { rank: 1, connected: &[], kernel_routes: true }), Err(RouteRefusal::ExitBelowRank2 { rank: 1 }));
    }

    /// The laptop on 192.168.1.0/24 at home must not send its own LAN through
    /// the studio router, however the owner granted it.
    #[test]
    fn a_route_over_this_devices_own_network_is_refused() {
        let lan = [pf("192.168.1.0/24")];
        for cidr in ["192.168.1.0/24", "192.168.1.128/25", "192.168.0.0/16"] {
            assert_eq!(
                decide_route(cidr, &RouteFacts { rank: 3, connected: &lan, kernel_routes: true }),
                Err(RouteRefusal::OverlapsConnected(lan[0])),
                "{cidr}"
            );
        }
        assert!(decide_route("192.168.2.0/24", &RouteFacts { rank: 1, connected: &lan, kernel_routes: true }).is_ok(), "a neighbour is fine");
        let words = RouteRefusal::OverlapsConnected(lan[0]).words("192.168.1.0/24", "studio");
        assert!(words.contains("192.168.1.0/24") && words.contains("studio") && words.contains("this device's own network"), "{words}");
    }

    /// The laptop on 192.168.1.0/24 is granted the studio LAN after its first
    /// announce: nothing is installed before or after, but the refusal changed
    /// from "not granted" to "overlaps your own network", and the person must
    /// read it. Comparing the installed set alone said nothing at all (the
    /// namespace run, 2026-12-30: no refusal in laptop.log).
    #[test]
    fn a_new_refusal_is_news_even_when_nothing_installed_changes() {
        let lan = pf("192.168.1.0/24");
        let adv = vec!["192.168.1.0/24".to_string()];
        let before = accept_advertised(&adv, &[0], &[lan], true);
        let after = accept_advertised(&adv, &[1], &[lan], true);
        assert_eq!(before.accepted, after.accepted, "nothing installed either way");
        assert_eq!(
            route_news(&before, &after),
            vec![RouteNews::Refused("192.168.1.0/24".into(), RouteRefusal::OverlapsConnected(lan))]
        );
        assert!(route_news(&after, &after).is_empty(), "the same decision again is no news");
        assert!(route_news(&RouteAcceptance::default(), &before).is_empty(), "an ungranted prefix is not news");
    }

    /// THE LOSING ORDER (namespace run 3, 2026-12-30): the laptop judged its
    /// routes at one store revision, and studio's announce, cached because it
    /// arrived before the channel was ready, was replayed afterwards under the
    /// same revision. Judged by the basis alone it was never decided: no
    /// refusal reached laptop.log, and a granted prefix would never have
    /// installed. A claim no decision has seen is judged whatever the basis.
    #[test]
    fn a_claim_made_after_its_basis_was_judged_is_still_judged() {
        let lan = pf("192.168.1.0/24");
        let basis = RouteBasis { revision: 7, connected: vec![lan], kernel_routes: true, epoch: 1 };
        let mut book: RouteBook<u8> = RouteBook::default();
        let link = std::sync::Arc::new(0u8);
        book.claim("mac", [1; 32], "mac", Vec::new(), &link);
        assert!(book.judge(basis.clone(), |_| true, |_, _| 0).is_empty());
        book.claim("studio", [2; 32], "studio", vec!["192.168.1.0/24".into()], &link);
        let ch = book.judge(basis.clone(), |_| true, |_, _| 1);
        assert_eq!(ch.len(), 1, "studio's replayed claim is decided");
        assert_eq!(ch[0].news, vec![RouteNews::Refused("192.168.1.0/24".into(), RouteRefusal::OverlapsConnected(lan))]);
        assert!(book.judge(basis, |_| true, |_, _| 1).is_empty(), "and decided once");
    }

    /// The same order on the phone: a replayed, granted prefix installs.
    #[test]
    fn a_replayed_granted_prefix_installs() {
        let basis = RouteBasis { revision: 3, connected: Vec::new(), kernel_routes: true, epoch: 1 };
        let mut book: RouteBook<u8> = RouteBook::default();
        let link = std::sync::Arc::new(0u8);
        assert!(book.judge(basis.clone(), |_| true, |_, _| 0).is_empty());
        book.claim("studio", [2; 32], "studio", vec!["192.168.1.0/24".into()], &link);
        let ch = book.judge(basis, |_| true, |_, _| 1);
        assert_eq!(ch[0].install, Some(vec!["192.168.1.0/24".to_string()]));
    }

    /// A link retired while its peer's announce stays verified (the
    /// heartbeat's Down repair retires and redials without touching the
    /// announce state) is released by its own teardown: the book holds no
    /// reference to its transport, so the socket is not kept open, and the
    /// claim leaves at the next judgement (idle-cpu gate I3: eight churned
    /// direct links' sockets held until the daemon exited).
    #[test]
    fn a_claim_never_keeps_its_link_alive() {
        let basis = RouteBasis { revision: 1, connected: Vec::new(), kernel_routes: true, epoch: 1 };
        let mut book: RouteBook<u8> = RouteBook::default();
        let link = std::sync::Arc::new(0u8);
        book.claim("studio", [2; 32], "studio", vec!["10.0.0.0/8".into()], &link);
        let acceptance = accept_advertised(&["10.0.0.1/32".to_string()], &[1], &[], true);
        book.decided("mac", [1; 32], "mac", vec!["10.0.0.1/32".into()], &link, acceptance);
        assert_eq!(std::sync::Arc::strong_count(&link), 1, "the book owns no transport");
        assert_eq!(book.claims().count(), 2);
        let weak = std::sync::Arc::downgrade(&link);
        drop(link);
        assert!(weak.upgrade().is_none(), "the link's own release frees it");
        assert_eq!(book.claims().count(), 0, "a claim whose link is gone is not shown");
        assert!(book.judge(basis, |_| true, |_, _| 1).is_empty(), "nor judged");
        assert!(book.is_empty(), "and leaves the book though its peer is still verified");
    }

    #[test]
    fn a_peer_no_longer_verified_leaves_the_book() {
        let basis = RouteBasis { revision: 1, connected: Vec::new(), kernel_routes: true, epoch: 1 };
        let mut book: RouteBook<u8> = RouteBook::default();
        let link = std::sync::Arc::new(0u8);
        book.claim("studio", [2; 32], "studio", vec!["10.0.0.0/8".into()], &link);
        assert!(book.judge(basis, |p| p != "studio", |_, _| 1).is_empty());
        assert!(book.is_empty());
    }

    #[test]
    fn installs_and_withdrawals_are_news() {
        let adv = vec!["192.168.1.0/24".to_string()];
        let none = accept_advertised(&adv, &[0], &[], true);
        let some = accept_advertised(&adv, &[1], &[], true);
        assert_eq!(route_news(&none, &some), vec![RouteNews::Installed(adv.clone())]);
        assert_eq!(route_news(&some, &none), vec![RouteNews::Withdrawn(adv.clone())]);
    }

    #[test]
    fn acceptance_restates_the_whole_set_once_each_normalized() {
        let adv: Vec<String> = ["192.168.1.5/24", "192.168.1.0/24", "10.66.0.0/24", "0.0.0.0/0", "bad"].iter().map(|s| s.to_string()).collect();
        let r = accept_advertised(&adv, &[1, 1, 0, 1], &[], true);
        assert_eq!(r.accepted, vec!["192.168.1.0/24".to_string()]);
        assert_eq!(
            r.refused,
            vec![
                ("10.66.0.0/24".to_string(), RouteRefusal::NotGranted),
                ("0.0.0.0/0".to_string(), RouteRefusal::ExitBelowRank2 { rank: 1 }),
                ("bad".to_string(), RouteRefusal::Malformed),
            ]
        );
        assert!(accept_advertised(&[], &[], &[], true).accepted.is_empty(), "nothing advertised is a withdrawal");
    }

    /// The router serves exactly the granted prefixes it can carry: inside a
    /// network it is on, or an exit route, and nothing at all without
    /// forwarding. Checked against every subset of a small universe.
    #[test]
    fn the_router_serves_granted_prefixes_it_is_on_and_only_those() {
        let networks = [pf("192.168.1.0/24"), pf("10.0.0.0/16")];
        let universe = ["192.168.1.0/24", "192.168.1.128/25", "192.168.0.0/16", "10.0.5.0/24", "172.16.0.0/12", "0.0.0.0/0", "::/0"];
        let on = |c: &str| matches!(c, "192.168.1.0/24" | "192.168.1.128/25" | "10.0.5.0/24" | "0.0.0.0/0" | "::/0");
        for mask in 0u32..(1 << universe.len()) {
            let granted: Vec<Prefix> = (0..universe.len()).filter(|i| mask & (1 << i) != 0).map(|i| pf(universe[i])).collect();
            let mut want: Vec<String> =
                (0..universe.len()).filter(|i| mask & (1 << i) != 0 && on(universe[*i])).map(|i| universe[i].to_string()).collect();
            want.sort();
            assert_eq!(served_prefixes(&granted, &networks, true), want, "{granted:?}");
            assert!(served_prefixes(&granted, &networks, false).is_empty(), "no forwarding, nothing served");
        }
        assert!(served_prefixes(&[pf("192.168.1.0/24")], &[], true).is_empty(), "a router on no network serves no LAN");
    }

    /// Granted is in use; none is none; a name picks among the granted; two
    /// granted with no name is no pick at all, never an arbitrary one.
    #[test]
    fn the_exit_choice_is_the_grant_unless_the_device_says_otherwise() {
        let one = vec!["studio".to_string()];
        let two = vec!["studio".to_string(), "nas".to_string()];
        assert_eq!(ExitPref::parse(None), ExitPref::Granted);
        assert_eq!(ExitPref::parse(Some(" ")), ExitPref::Granted);
        assert_eq!(ExitPref::parse(Some("granted")), ExitPref::Granted);
        assert_eq!(ExitPref::parse(Some("None")), ExitPref::Off);
        assert_eq!(ExitPref::parse(Some("nas")), ExitPref::Router("nas".into()));
        assert_eq!(exit_choice(&ExitPref::Granted, &one).as_deref(), Some("studio"));
        assert_eq!(exit_choice(&ExitPref::Granted, &[]), None);
        assert_eq!(exit_choice(&ExitPref::Granted, &two), None, "two granted, none named: no arbitrary pick");
        assert_eq!(exit_choice(&ExitPref::Off, &one), None);
        assert_eq!(exit_choice(&ExitPref::Router("nas".into()), &two).as_deref(), Some("nas"));
        assert_eq!(exit_choice(&ExitPref::Router("nas".into()), &one), None, "a router not granted is no exit node");
        // Order never decides: the same answer whichever claim came last.
        let rev: Vec<String> = two.iter().rev().cloned().collect();
        for pref in [ExitPref::Granted, ExitPref::Off, ExitPref::Router("studio".into())] {
            assert_eq!(exit_choice(&pref, &two), exit_choice(&pref, &rev));
        }
    }

    /// A router that cannot forward says why, one reason per case, and the
    /// device its exit grant names says that router is granted but cannot
    /// carry it, never that nothing is granted.
    #[test]
    fn a_granted_exit_a_router_cannot_carry_is_said_with_its_reason() {
        assert_eq!(forward_block(true), Some(if cfg!(target_os = "linux") { ForwardBlock::Userspace } else { ForwardBlock::Platform }));
        assert_eq!(can_forward(false), cfg!(target_os = "linux"));
        assert_eq!(can_forward(false), forward_block(false).is_none());
        let codes: Vec<&str> = ForwardBlock::ALL.iter().map(|b| b.code()).collect();
        assert!(!codes.contains(&NOT_SERVING), "{codes:?}");
        let userspace = filament_overlay::Facts { forwards: false, networks: vec![], cannot_forward: Some("userspace".into()) };
        let forwarding = filament_overlay::Facts { forwards: true, ..Default::default() };
        let got = unusable_exits([
            ("dovm", 3, false, &userspace),
            ("nas", 3, true, &forwarding),
            ("lan", 1, false, &userspace),
            ("studio", 2, false, &forwarding),
            ("dovm", 3, false, &userspace),
        ], None);
        assert_eq!(
            got,
            vec![
                UnusableExit { router: "dovm".into(), why: "userspace".into() },
                UnusableExit { router: "studio".into(), why: NOT_SERVING.into() },
            ],
            "granted at rank 2 or more and advertising none; an advertising router is usable, a rank-1 grant is no exit grant"
        );
    }

    /// On a device whose overlay runs in userspace no exit route installs
    /// (`decide_route` refuses it: `NoKernelRoute`), so every exit granted to
    /// it is unusable, said as this device's reason, not the router's; a
    /// rank-1 grant is still no exit grant.
    #[test]
    fn a_granted_exit_on_a_userspace_device_is_unusable_for_this_devices_reason() {
        let forwarding = filament_overlay::Facts { forwards: true, ..Default::default() };
        let got = unusable_exits([("nas", 3, true, &forwarding), ("lan", 1, true, &forwarding)], Some(ForwardBlock::Userspace));
        assert_eq!(got, vec![UnusableExit { router: "nas".into(), why: "here-userspace".into() }]);
        assert_eq!(
            decide_route("0.0.0.0/0", &RouteFacts { rank: 3, connected: &[], kernel_routes: false }),
            Err(RouteRefusal::NoKernelRoute)
        );
        assert!(RouteRefusal::NoKernelRoute.is_notable());
    }
}
