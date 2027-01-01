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
//! TUNLION'S OWN TRAFFIC IS NOT CARVED OUT BY ADDRESS. Every socket tunlion
//! opens to the underlay (direct QUIC, WebRTC's ICE, STUN and TURN sockets,
//! TURN bridges, signaling) is marked where it is made
//! (`filament_transport::underlay::bind_underlay`): on Linux an fwmark that a
//! rule ahead of the exit table sends to main, on macOS a binding to the
//! physical interface. So whatever path a link takes (direct, WebRTC, a TURN
//! relay) and however often it moves, the plan does not change with it, and
//! nothing lists addresses that can go stale.
//!
//! WHAT IS CARVED OUT: loopback and link-local, which were never ours to
//! capture, and RFC1918: an exit node is for reaching the internet;
//! silently capturing the LAN breaks printers and NAS boxes. A subnet route
//! deliberately advertised for a LAN prefix still wins by being longer.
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
//! it, with the private ranges pinned through the original gateway (no
//! policy routing on macOS); Android the VPN interface's own route set;
//! elsewhere refused. What is installed is read back every pass, never
//! remembered ([`policy_pass`], [`split_pass`]).
//! The platforms only render that decision (`install_plan`, `helper_lines`).

use std::net::IpAddr;

/// The dedicated routing table. High enough to stay clear of the distro tables
/// (local 255, main 254, default 253), and named here rather than inlined so
/// setup and teardown cannot disagree about which table they mean.
pub const EXIT_TABLE: &str = "51820";
/// Rule priority. Below the main-table rule's 32766, and in Linux policy routing
/// a lower number is consulted first.
pub const EXIT_RULE_PRIORITY: &str = "5182";
/// The underlay rule, consulted just before the exit rule: a socket marked
/// as underlay (`filament_transport::underlay::MARK`) looks up main, so no
/// exit route can capture tunlion's own traffic whatever its address.
pub const UNDERLAY_RULE_PRIORITY: &str = "5181";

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

/// The prefixes a Linux exit route leaves on the ordinary path: loopback,
/// link-local and the private ranges ([`PRIVATE_V4`]). Tunlion's own
/// traffic is not listed: its sockets are marked where they are made
/// (`filament_transport::underlay::bind_underlay`) and the underlay rule
/// sends them to main, whatever address they talk to, so the plan does not
/// change when a link moves. Pure.
pub fn carve_outs() -> Vec<String> {
    let mut out: Vec<String> = ["127.0.0.0/8", "169.254.0.0/16"].into_iter().chain(PRIVATE_V4).map(String::from).collect();
    out.sort();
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
    // The underlay rule before the exit rule: tunlion's own marked sockets
    // never meet the exit table.
    plan.push(vec![
        "rule".into(),
        "add".into(),
        "fwmark".into(),
        format!("{:#x}", filament_transport::underlay::MARK),
        "lookup".into(),
        "main".into(),
        "priority".into(),
        UNDERLAY_RULE_PRIORITY.into(),
    ]);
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

/// What the Linux routing holds of the exit routes now: the exit rules and
/// underlay rules by count (a killed daemon's, or one added twice, count),
/// and the exit table's routes ("0.0.0.0/0" for the captured default,
/// "throw <prefix>" for a bypass). Read from `ip rule show` and `ip route
/// show table`, never remembered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyInstalled {
    pub exit_rules: usize,
    pub underlay_rules: usize,
    pub routes: Vec<String>,
}

impl PolicyInstalled {
    /// Is anything of an exit route in place?
    pub fn any(&self) -> bool {
        self.exit_rules > 0 || self.underlay_rules > 0 || !self.routes.is_empty()
    }

    /// Does the table capture traffic (a default route in it)?
    pub fn captures(&self) -> bool {
        self.exit_rules > 0 && self.routes.iter().any(|r| !r.starts_with("throw "))
    }
}

/// [`PolicyInstalled`] from `ip rule show` and `ip -4 route show table
/// EXIT_TABLE`. Pure.
pub fn parse_policy(rules: &str, table: &str) -> PolicyInstalled {
    let mark = format!("fwmark {:#x}", filament_transport::underlay::MARK);
    let mut p = PolicyInstalled::default();
    for l in rules.lines().map(str::trim) {
        let Some((prio, rest)) = l.split_once(':') else { continue };
        if prio == EXIT_RULE_PRIORITY && rest.contains(&format!("lookup {EXIT_TABLE}")) {
            p.exit_rules += 1;
        } else if prio == UNDERLAY_RULE_PRIORITY && rest.contains(&mark) {
            p.underlay_rules += 1;
        }
    }
    for l in table.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w.as_slice() {
            ["throw", net, ..] => p.routes.push(format!("throw {net}")),
            ["default", ..] => p.routes.push("0.0.0.0/0".to_string()),
            [net, ..] => p.routes.push(net.to_string()),
            [] => {}
        }
    }
    p.routes.sort();
    p
}

/// The exit table's listing from `ip -4 route show table EXIT_TABLE`: its
/// output, or empty where the table does not exist yet (iproute2 says so
/// and fails: a table is created by its first route). Any other failure is
/// an error. Pure.
pub fn exit_table_listing(success: bool, stdout: &str, stderr: &str) -> Result<String, String> {
    if success {
        Ok(stdout.to_string())
    } else if stderr.contains("FIB table does not exist") {
        Ok(String::new())
    } else {
        Err(stderr.trim().to_string())
    }
}

/// What [`install_plan`] puts in place for `routes`, in [`PolicyInstalled`]'s
/// terms. Pure.
pub fn policy_expected(routes: &ExitRoutes) -> PolicyInstalled {
    let mut r: Vec<String> = routes.bypass.iter().map(|b| format!("throw {b}")).chain(routes.capture.iter().cloned()).collect();
    r.sort();
    PolicyInstalled { exit_rules: 1, underlay_rules: 1, routes: r }
}

/// Take down exactly what `installed` holds: every exit rule first (while
/// one stands the table is live, and an emptied table under it black-holes
/// rather than falling through to main), then the table, then every
/// underlay rule. As many deletions as there are rules, read back, never a
/// blind retry. Pure.
pub fn teardown_plan(installed: &PolicyInstalled) -> Vec<Vec<String>> {
    let del = |prio: &str| vec!["rule".to_string(), "del".into(), "priority".into(), prio.to_string()];
    let mut plan: Vec<Vec<String>> = (0..installed.exit_rules).map(|_| del(EXIT_RULE_PRIORITY)).collect();
    if !installed.routes.is_empty() {
        plan.push(vec!["route".into(), "flush".into(), "table".into(), EXIT_TABLE.into()]);
    }
    plan.extend((0..installed.underlay_rules).map(|_| del(UNDERLAY_RULE_PRIORITY)));
    plan
}

/// The Linux routing, as the policy reconcile sees it: the daemon's `ip`, or
/// the model test's fake.
pub trait PolicyHost {
    /// What is installed now.
    fn installed(&mut self) -> Result<PolicyInstalled, String>;
    /// Run one `ip` plan.
    fn run(&mut self, plan: &[Vec<String>]) -> Result<(), String>;
}

/// What one [`policy_pass`] left.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyPass {
    /// Routes capture traffic after the pass (what `inUse` reads).
    pub captures: bool,
    /// Routes were put in place, or taken down, in this pass.
    pub installed: bool,
    pub withdrawn: bool,
    /// Why the routing does not hold the decision after the pass.
    pub error: Option<String>,
}

/// ONE Linux reconcile pass, against what `ip` reports rather than a
/// memory of it: read, and when it is not exactly `want` (or nothing when
/// none), take down what stands and install `want`, then read again. The
/// install is idempotent by construction (it starts from nothing), and a
/// daemon restarted after a killed one finds and removes its routes.
pub fn policy_pass(host: &mut impl PolicyHost, dev: &str, want: Option<&ExitRoutes>) -> PolicyPass {
    let mut pass = PolicyPass::default();
    let before = match host.installed() {
        Ok(i) => i,
        Err(e) => {
            pass.error = Some(format!("the exit routes could not be read: {e}"));
            return pass;
        }
    };
    let expected = want.map(policy_expected).unwrap_or_default();
    if before != expected {
        let mut failed = None;
        if before.any() {
            failed = host.run(&teardown_plan(&before)).err();
            pass.withdrawn = want.is_none();
        }
        if let (None, Some(w)) = (&failed, want) {
            failed = host.run(&install_plan(dev, w)).err();
            pass.installed = true;
        }
        pass.error = failed;
    }
    match host.installed() {
        Ok(after) => {
            pass.captures = after.captures();
            if after != expected && pass.error.is_none() {
                pass.error = Some("the exit routes are not as decided".into());
            }
        }
        Err(e) => pass.error = Some(format!("the exit routes could not be read: {e}")),
    }
    pass
}

/// The private IPv4 ranges an exit route never captures, on every platform:
/// the one list in `tunlion_access::net`, which the router's exit check reads
/// too. An exit node is for reaching the internet; silently capturing the LAN
/// breaks printers and NAS boxes. A granted subnet route inside one is longer
/// and still wins.
pub use tunlion_access::net::PRIVATE_V4;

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
    /// The exit node's underlay addresses, where its link has one (a direct
    /// QUIC link); `None` for a WebRTC link, whose path is an ICE pair.
    pub exit_underlay: Option<&'a [IpAddr]>,
    /// Can tunlion's own sockets be kept off the route here
    /// (`filament_transport::underlay`): Linux can mark them (CAP_NET_ADMIN),
    /// macOS knows the physical interface to bind them to.
    pub bypass_ready: bool,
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
/// Tunlion's own traffic is kept off the route by marking its sockets, not
/// by listing addresses, so the plan depends only on the exit's families.
///
/// - nothing live and chosen: [`ExitPlan::Idle`];
/// - Linux: `0.0.0.0/0` in the dedicated table with [`carve_outs`] thrown back
///   to main; an IPv6 exit route is not implemented there, so a v6-only exit is
///   refused and a dual one carries IPv4 only (IPv6 keeps its own path);
/// - macOS: [`split_halves`] of each family the exit serves, with the
///   [`PRIVATE_V4`] ranges pinned for IPv4; an exit whose own address in a
///   captured family is not [`pinnable`] (another VPN's, shared space, an
///   overlay) is refused: tunlion's sockets leave by the physical interface,
///   which cannot reach it;
/// - Android: the default routes themselves on the VPN interface, whose own
///   sockets are disallowed from it;
/// - any link to the exit will do (direct, WebRTC, relayed): tunlion's own
///   sockets are kept off the route whatever path they take; a capture where
///   they cannot be (`bypass_ready` false) is refused, or the tunnel would
///   route through itself.
pub fn exit_plan(capture: Capture, i: &ExitInputs) -> ExitPlan {
    if i.defaults.is_empty() {
        return ExitPlan::Idle;
    }
    let v4 = i.defaults.iter().any(|(n, l)| is_default_route(*n, *l) && n.is_ipv4());
    let v6 = i.defaults.iter().any(|(n, l)| is_default_route(*n, *l) && n.is_ipv6());
    match capture {
        Capture::Unsupported => {
            return ExitPlan::Refused("using an exit node is not implemented on this platform yet".into());
        }
        Capture::VpnInterface => {
            return ExitPlan::Install(ExitRoutes { capture: exit_defaults(i.defaults), bypass: Vec::new() });
        }
        Capture::PolicyTable | Capture::SplitDefault => {}
    }
    let exit_underlay = i.exit_underlay.unwrap_or(&[]);
    if !i.bypass_ready {
        return ExitPlan::Refused(match capture {
            Capture::PolicyTable => "not using the exit node: this daemon cannot mark its own traffic to keep it off the route (it needs CAP_NET_ADMIN)".into(),
            _ => "not using the exit node: there is no physical interface to keep tunlion's own traffic on".into(),
        });
    }
    match capture {
        Capture::PolicyTable => {
            if !v4 {
                return ExitPlan::Refused("an IPv6 exit route is not implemented on Linux; IPv6 keeps its own path".into());
            }
            let mut capture: Vec<String> = exit_defaults(i.defaults);
            capture.retain(|c| !c.contains(':'));
            ExitPlan::Install(ExitRoutes { capture, bypass: carve_outs() })
        }
        _ => {
            let private = |a: &IpAddr| PRIVATE_V4.iter().any(|p| p.parse::<tunlion_access::Prefix>().expect("built-in prefix").contains(*a));
            if let Some(a) = exit_underlay.iter().find(|a| (if a.is_ipv4() { v4 } else { v6 }) && !pinnable(**a) && !private(a)) {
                return ExitPlan::Refused(format!(
                    "not using the exit node: its address {a} is not reachable by the physical interface tunlion's own traffic leaves by"
                ));
            }
            let bypass: Vec<String> = if v4 { PRIVATE_V4.map(String::from).to_vec() } else { Vec::new() };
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

/// Why the network helper did not do an `exit` request. Typed, never read
/// from the helper's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperFault {
    /// The helper does not know the request form (an older protocol):
    /// nothing of this kind was installed by it.
    Predates,
    /// It refused, or could not be asked; its reason.
    Refused(String),
}

impl std::fmt::Display for HelperFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HelperFault::Predates => {
                let helper = crate::l3::tun::helper::HELPER_NAME;
                f.write_str(&crate::l3::tun::helper::refresh(&format!("{helper} predates exit nodes")))
            }
            HelperFault::Refused(r) => f.write_str(r),
        }
    }
}

/// The network helper, as the split exit reconcile sees it: the one owner
/// of what is installed. The macOS daemon's is its helper session; the
/// model test's is a fake helper over an in-memory routing table.
pub trait SplitHost {
    /// One `exit` request.
    fn request(&mut self, line: &str) -> Result<(), HelperFault>;
    /// `exit status`: what the helper has installed, as the routing table
    /// holds it now.
    fn status(&mut self) -> Result<crate::l3::tun::helper::ExitStatus, HelperFault>;
}

/// The split exit routes wanted for one exit node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitInstalled {
    pub exit: String,
    pub routes: ExitRoutes,
}

/// What one [`split_pass`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitPass {
    /// The exit whose split routes the helper reports installed after the
    /// pass: what `status` says is in use. `None` exactly when it reports
    /// no half.
    pub in_use: Option<String>,
    /// The helper's report did not match what the previous pass decided
    /// (something outside the reconcile changed the routes): what, one
    /// sentence. Corrected in this pass.
    pub corrected: Option<String>,
    /// Why the routes are not the decision after the pass.
    pub error: Option<String>,
}

/// Does the helper's report hold exactly `want`: its halves and every
/// wanted pin (extra pins of ours are taken down by the pass)? Pure.
fn holds(st: &crate::l3::tun::helper::ExitStatus, want: Option<&SplitInstalled>) -> bool {
    match want {
        None => st.halves.is_empty(),
        Some(w) => st.halves == w.routes.capture && w.routes.bypass.iter().all(|b| st.pins.contains(b)),
    }
}

/// ONE reconcile pass of split exit routes, against the helper's report of
/// what is installed rather than a memory of it: read (`exit status`),
/// compare with `want` (the decision, [`exit_plan`]), correct, read again.
/// `decided` is only what the previous pass decided, so a difference the
/// helper reports from it is said as a correction. Afterwards the helper
/// holds exactly `want` (no half when it is none, every wanted pin, none of
/// ours extra), or, when it refused, no half without every wanted pin; and
/// `in_use` is read from its report, never from the choice.
pub fn split_pass(host: &mut impl SplitHost, decided: &mut Option<SplitInstalled>, want: Option<SplitInstalled>) -> SplitPass {
    let mut pass = SplitPass::default();
    let name = |w: Option<&SplitInstalled>, d: &Option<SplitInstalled>| {
        w.or(d.as_ref()).map_or_else(|| "an exit node".to_string(), |x| x.exit.clone())
    };
    let st = match host.status() {
        Ok(st) => st,
        // An older helper installed none: there is nothing to undo, and an
        // exit cannot be used until it is refreshed.
        Err(HelperFault::Predates) => {
            *decided = want.clone();
            if want.is_some() {
                pass.error = Some(HelperFault::Predates.to_string());
            }
            return pass;
        }
        // What is installed is unknown: nothing is claimed in use.
        Err(HelperFault::Refused(e)) => {
            pass.error = Some(format!("the network helper could not say what is installed: {e}"));
            return pass;
        }
    };
    if !holds(&st, decided.as_ref()) {
        pass.corrected = Some(match decided.as_ref() {
            Some(d) => format!("the exit routes to {} were not all installed", d.exit),
            None => "exit routes were installed with none wanted".to_string(),
        });
    }
    let mut failed: Option<HelperFault> = None;
    match &want {
        None => {
            if !st.halves.is_empty() || !st.pins.is_empty() {
                failed = host.request(HELPER_OFF).err();
            }
        }
        Some(w) if st.halves == w.routes.capture => {
            // The halves stand: every missing pin first, then the ones no
            // longer wanted go, then the pins follow the gateway.
            for m in w.routes.bypass.iter().filter(|b| !st.pins.contains(b)) {
                if let Err(e) = host.request(&format!("exit pin {m}")) {
                    failed = Some(e);
                    break;
                }
            }
            if failed.is_none() {
                for extra in st.pins.iter().filter(|p| !w.routes.bypass.contains(p)) {
                    let _ = host.request(&format!("exit unpin {extra}"));
                }
                failed = host.request(HELPER_CHECK).err();
            }
        }
        Some(w) => {
            // Start clean, then pins before halves (`helper_lines`).
            if !st.halves.is_empty() || !st.pins.is_empty() {
                failed = host.request(HELPER_OFF).err();
            }
            if failed.is_none() {
                for line in helper_lines(&w.routes) {
                    if let Err(e) = host.request(&line) {
                        failed = Some(e);
                        break;
                    }
                }
            }
        }
    }
    let mut after = host.status();
    // Never a half that is not exactly the decision with every wanted pin:
    // it would carry the tunnel's own traffic into the tunnel. Take it down.
    if let Ok(a) = &after {
        if !a.halves.is_empty() && !holds(a, want.as_ref()) {
            let _ = host.request(HELPER_OFF);
            after = host.status();
        }
    }
    *decided = want.clone();
    match after {
        Err(e) => pass.error = Some(format!("the network helper could not say what is installed: {e}")),
        Ok(a) => {
            if !a.halves.is_empty() {
                pass.in_use = Some(name(want.as_ref(), decided));
            }
            if !holds(&a, want.as_ref()) {
                pass.error = Some(failed.map_or_else(|| "the exit routes are not as decided".to_string(), |f| f.to_string()));
            }
        }
    }
    pass
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Linux routes for an IPv4 exit.
    fn linux() -> ExitRoutes {
        let v4 = [("0.0.0.0".parse().unwrap(), 0)];
        let exit: Vec<IpAddr> = vec!["198.51.100.1".parse().unwrap()];
        match exit_plan(Capture::PolicyTable, &ExitInputs { defaults: &v4, exit_underlay: Some(&exit), bypass_ready: true }) {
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

    /// No address of tunlion's own is listed: its sockets are marked, so the
    /// plan is the same whichever addresses its links use.
    #[test]
    fn carve_outs_are_fixed_ranges_only() {
        assert!(carve_outs().iter().all(|c| !c.ends_with("/32") && !c.contains(':')), "{:?}", carve_outs());
        assert_eq!(linux(), linux());
    }

    #[test]
    fn private_ranges_and_loopback_are_not_captured() {
        let c = carve_outs();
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
        let plan = install_plan("tunlion0", &linux());
        let defaults: Vec<_> = plan
            .iter()
            .filter(|c| c.contains(&"0.0.0.0/0".to_string()))
            .collect();
        assert_eq!(defaults.len(), 1);
        assert!(defaults[0].contains(&"table".to_string()));
        assert!(defaults[0].contains(&EXIT_TABLE.to_string()));
        assert!(
            !plan.iter().any(|c| c[0] == "route" && c.contains(&"main".to_string())),
            "no route in this plan may touch the main table"
        );
        let underlay = plan.iter().position(|c| c.contains(&UNDERLAY_RULE_PRIORITY.to_string())).expect("the underlay rule");
        let exit = plan.iter().position(|c| c.contains(&EXIT_RULE_PRIORITY.to_string())).expect("the exit rule");
        assert!(underlay < exit && UNDERLAY_RULE_PRIORITY < EXIT_RULE_PRIORITY, "marked sockets look up main first");
        assert!(plan[underlay].contains(&format!("{:#x}", filament_transport::underlay::MARK)));
    }

    /// A half-applied plan must fail safe: the escape hatch before the trap.
    #[test]
    fn carve_outs_are_installed_before_the_default_route() {
        let plan = install_plan("tunlion0", &linux());
        let default_at = plan
            .iter()
            .position(|c| c.contains(&"0.0.0.0/0".to_string()))
            .unwrap();
        let peer_at = plan
            .iter()
            .position(|c| c.contains(&"10.0.0.0/8".to_string()))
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
        let plan = install_plan("tunlion0", &linux());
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
        let plan = teardown_plan(&PolicyInstalled { exit_rules: 2, underlay_rules: 1, routes: vec!["0.0.0.0/0".into()] });
        assert_eq!(plan.len(), 4, "one deletion per rule read back, then the table: {plan:?}");
        assert_eq!((plan[0][1].as_str(), plan[0][3].as_str()), ("del", EXIT_RULE_PRIORITY));
        assert_eq!((plan[1][1].as_str(), plan[1][3].as_str()), ("del", EXIT_RULE_PRIORITY));
        assert_eq!((plan[2][0].as_str(), plan[2][1].as_str()), ("route", "flush"));
        assert_eq!(plan[3][3], UNDERLAY_RULE_PRIORITY);
        assert!(teardown_plan(&PolicyInstalled::default()).is_empty());
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The one decision, over every platform, every subset of {v4 default,
    /// v6 default}, every shape of the exit's underlay and whether tunlion's
    /// own sockets can be kept off the route: what is captured is exactly the
    /// families served where the platform can carry them, the bypass is fixed
    /// ranges only (no address of tunlion's own, whatever its links use), and
    /// nothing is captured where tunlion's own sockets could not be kept off.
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
        for capture in [Capture::PolicyTable, Capture::SplitDefault, Capture::VpnInterface, Capture::Unsupported] {
            for defaults in families {
                for exit_underlay in unders {
                    for bypass_ready in [true, false] {
                        let plan = exit_plan(capture, &ExitInputs { defaults, exit_underlay, bypass_ready });
                        let (v4, v6) = (defaults.iter().any(|d| d.0.is_ipv4()), defaults.iter().any(|d| d.0.is_ipv6()));
                        let case = format!("{capture:?} {defaults:?} {exit_underlay:?} ready {bypass_ready}: {plan:?}");
                        if defaults.is_empty() {
                            assert_eq!(plan, ExitPlan::Idle, "{case}");
                            continue;
                        }
                        let routes = match (&plan, capture) {
                            (ExitPlan::Refused(_), Capture::Unsupported) => continue,
                            (ExitPlan::Refused(_), Capture::PolicyTable | Capture::SplitDefault) if !bypass_ready => continue,
                            (ExitPlan::Refused(_), Capture::PolicyTable) if !v4 => continue,
                            (ExitPlan::Install(r), _) => r.clone(),
                            _ => panic!("unexpected {case}"),
                        };
                        match capture {
                            Capture::VpnInterface => {
                                assert_eq!(routes.capture, exit_defaults(defaults), "{case}");
                                assert!(routes.bypass.is_empty(), "{case}");
                            }
                            Capture::PolicyTable => {
                                assert!(bypass_ready, "{case}");
                                assert_eq!(routes.capture, vec!["0.0.0.0/0".to_string()], "{case}");
                                assert_eq!(routes.bypass, carve_outs(), "{case}");
                            }
                            Capture::SplitDefault => {
                                assert!(bypass_ready, "{case}");
                                assert_eq!(routes.capture, split_halves(v4, v6), "{case}");
                                let want: Vec<String> = if v4 { PRIVATE_V4.map(String::from).to_vec() } else { Vec::new() };
                                assert_eq!(routes.bypass, want, "{case}");
                            }
                            Capture::Unsupported => unreachable!(),
                        }
                    }
                }
            }
        }
    }

    /// A split exit pins the private ranges first, then the halves; no
    /// address of tunlion's own (its sockets leave by the physical interface).
    #[test]
    fn a_split_exit_pins_the_private_ranges_then_captures() {
        let defaults = [(ip("0.0.0.0"), 0)];
        let exit = [ip("162.35.114.254")];
        let ExitPlan::Install(r) = exit_plan(Capture::SplitDefault, &ExitInputs { defaults: &defaults, exit_underlay: Some(&exit), bypass_ready: true }) else {
            panic!("not installed")
        };
        let lines = helper_lines(&r);
        assert!(!lines.iter().any(|l| l.contains("162.35.114.254")), "{lines:?}");
        let on = lines.iter().position(|l| l == "exit on 4").expect("the halves go on");
        assert_eq!(on, lines.len() - 1, "pins first: {lines:?}");
    }

    /// Every line the daemon sends parses as the helper's request.
    #[test]
    fn helper_lines_are_helper_requests() {
        let r = ExitRoutes {
            capture: split_halves(true, true),
            bypass: PRIVATE_V4.map(String::from).to_vec(),
        };
        let mut all = helper_lines(&r);
        all.extend([HELPER_OFF.to_string(), HELPER_CHECK.to_string()]);
        all.push("exit unpin 10.0.0.0/8".to_string());
        for line in &all {
            assert!(
                matches!(crate::l3::tun::helper::parse(line), Ok(crate::l3::tun::helper::Request::Exit(_))),
                "{line}"
            );
        }
        assert!(all.contains(&"exit on 46".to_string()));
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

    /// An exit reached at an address the physical interface does not reach
    /// (shared space, another overlay, ULA: another VPN's) is refused on
    /// macOS, where tunlion's sockets leave by the physical interface; one on
    /// the LAN is kept local by the private ranges; an address of a family
    /// the exit does not carry is not in the way.
    #[test]
    fn a_split_exit_refuses_an_exit_address_it_cannot_keep_out() {
        let v4 = [(ip("0.0.0.0"), 0)];
        let both = [(ip("0.0.0.0"), 0), (ip("::"), 0)];
        let plan = |defaults: &[(IpAddr, u8)], exit: &[IpAddr]| {
            exit_plan(Capture::SplitDefault, &ExitInputs { defaults, exit_underlay: Some(exit), bypass_ready: true })
        };
        for bad in ["100.100.7.1", "198.18.0.9", "127.0.0.1", "169.254.3.3"] {
            assert!(matches!(plan(&v4, &[ip(bad)]), ExitPlan::Refused(w) if w.contains(bad)), "{bad}");
            assert!(matches!(plan(&v4, &[ip("162.35.114.254"), ip(bad)]), ExitPlan::Refused(_)), "{bad} beside a public one");
        }
        assert!(matches!(plan(&both, &[ip("fd00::5")]), ExitPlan::Refused(_)), "ULA under ::/1");
        assert!(matches!(plan(&v4, &[ip("fd00::5"), ip("162.35.114.254")]), ExitPlan::Install(_)), "v6 is not captured");
        let ExitPlan::Install(r) = plan(&v4, &[ip("192.168.0.5")]) else { panic!("a LAN exit") };
        assert!(r.bypass.contains(&"192.168.0.0/16".to_string()));
        // Linux sends marked traffic to main, whose routes reach it.
        assert!(matches!(
            exit_plan(Capture::PolicyTable, &ExitInputs { defaults: &v4, exit_underlay: Some(&[ip("100.100.7.1")]), bypass_ready: true }),
            ExitPlan::Install(_)
        ));
    }

    use crate::l3::tun::utun_helper::{exit_pin_allowed, parse, ExitRequest, Request};
    use tunlion_access::Prefix;

    /// The network helper and the routing table, in memory: what the real
    /// helper does with each `exit` request, plus what the system does
    /// around it (a network change drops routes, a killed helper leaves its
    /// pins until its next start).
    struct FakeMac {
        table: Vec<(Prefix, String)>,
        dev: String,
        owned_pins: Vec<Prefix>,
        owned_halves: Vec<Prefix>,
        covered: Vec<Prefix>,
        recorded: Vec<Prefix>,
        refuse: u32,
        predates: bool,
        /// Requests that change routes (pin, unpin, on, off), answered.
        changes: usize,
    }

    impl FakeMac {
        fn new() -> Self {
            let table = [("127.0.0.0/8", "lo0"), ("192.168.0.0/24", "en0"), ("198.18.0.0/15", "utun6")]
                .iter()
                .map(|(p, d)| (p.parse().unwrap(), d.to_string()))
                .collect();
            FakeMac { table, dev: "utun6".into(), owned_pins: vec![], owned_halves: vec![], covered: vec![], recorded: vec![], refuse: 0, predates: false, changes: 0 }
        }
        /// The halves on the utun, read from the table itself (not from
        /// the helper's report the pass reads).
        fn halves(&self) -> Vec<String> {
            split_halves(true, true)
                .into_iter()
                .filter(|h| {
                    let p: Prefix = h.parse().unwrap();
                    self.table.iter().any(|(r, d)| *r == p && *d == self.dev)
                })
                .collect()
        }
        fn has_off_dev(&self, p: &str) -> bool {
            let p: Prefix = p.parse().unwrap();
            self.table.iter().any(|(r, d)| *r == p && *d != self.dev)
        }
        /// The session ends cleanly (daemon stop or restart, helper SIGTERM):
        /// the helper removes what the session owns.
        fn session_ends(&mut self) {
            let gone: Vec<Prefix> = self.owned_pins.drain(..).chain(self.owned_halves.drain(..)).collect();
            self.table.retain(|(r, _)| !gone.contains(r));
            self.recorded.clear();
            self.covered.clear();
        }
        /// The helper is killed outright: nothing is cleaned up. The daemon
        /// sees the session end and reopens: the old utun goes with its
        /// routes, and the new session's open clears the recorded pins.
        fn helper_killed_and_reopened(&mut self) {
            let dev = self.dev.clone();
            self.table.retain(|(_, d)| *d != dev);
            self.table.push(("198.18.0.0/15".parse().unwrap(), dev));
            self.owned_halves.clear();
            self.covered.clear();
            let rec: Vec<Prefix> = self.recorded.drain(..).collect();
            self.table.retain(|(r, _)| !rec.contains(r));
            self.owned_pins.clear();
        }
        /// A new network: the routes through the old gateway go.
        fn network_change(&mut self) {
            let dev = self.dev.clone();
            self.table.retain(|(r, d)| *d == dev || *d == "lo0" || (*d == "en0" && r.len < 32 && !PRIVATE_V4.contains(&r.to_string().as_str())));
        }
    }

    impl SplitHost for FakeMac {
        fn request(&mut self, line: &str) -> Result<(), HelperFault> {
            if self.predates {
                return Err(HelperFault::Predates);
            }
            if self.refuse > 0 {
                self.refuse -= 1;
                return Err(HelperFault::Refused("busy".into()));
            }
            let Ok(Request::Exit(x)) = parse(line) else { return Err(HelperFault::Refused(format!("not an exit request: {line}"))) };
            if !matches!(x, ExitRequest::Check | ExitRequest::Status) {
                self.changes += 1;
            }
            match x {
                ExitRequest::Pin(net) => {
                    if !exit_pin_allowed(net) {
                        return Err(HelperFault::Refused(format!("{net} may not be pinned")));
                    }
                    if !self.table.iter().any(|(r, d)| *r == net && *d != self.dev) {
                        self.table.push((net, "en0".into()));
                        self.owned_pins.push(net);
                        self.recorded.push(net);
                    } else if !self.owned_pins.contains(&net) && !self.covered.contains(&net) {
                        self.covered.push(net);
                    }
                }
                ExitRequest::Unpin(net) => {
                    self.covered.retain(|c| *c != net);
                    if let Some(i) = self.owned_pins.iter().position(|p| *p == net) {
                        self.owned_pins.remove(i);
                        self.table.retain(|(r, d)| !(*r == net && d == "en0"));
                    }
                }
                ExitRequest::On { v4, v6 } => {
                    for h in split_halves(v4, v6) {
                        let h: Prefix = h.parse().unwrap();
                        if !self.table.iter().any(|(r, d)| *r == h && *d == self.dev) {
                            self.table.push((h, self.dev.clone()));
                        }
                        if !self.owned_halves.contains(&h) {
                            self.owned_halves.push(h);
                        }
                    }
                }
                ExitRequest::Off => {
                    let gone: Vec<Prefix> = self.owned_halves.drain(..).chain(self.owned_pins.drain(..)).collect();
                    self.table.retain(|(r, _)| !gone.contains(r));
                    self.recorded.clear();
                    self.covered.clear();
                }
                ExitRequest::Status => {}
                ExitRequest::Check => {
                    for p in self.owned_pins.clone() {
                        if !self.table.iter().any(|(r, d)| *r == p && *d != self.dev) {
                            self.table.push((p, "en0".into()));
                        }
                    }
                }
            }
            Ok(())
        }
        fn status(&mut self) -> Result<crate::l3::tun::helper::ExitStatus, HelperFault> {
            if self.predates {
                return Err(HelperFault::Predates);
            }
            let lease = crate::l3::tun::utun_helper::Lease {
                conn: 1,
                name: self.dev.clone(),
                addrs: vec![],
                routes: self.owned_halves.clone(),
                pins: self
                    .owned_pins
                    .iter()
                    .map(|p| crate::l3::tun::utun_helper::Pin { net: *p, gw: crate::l3::tun::utun_helper::Gateway::Interface("en0".into()) })
                    .collect(),
                covered: self.covered.clone(),
            };
            Ok(crate::l3::tun::utun_helper::exit_status_of(&lease, &self.table))
        }
    }

    /// xorshift64*: seeded, so a failing sequence is reproducible by its seed.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Pref {
        Dovm,
        Granted,
        Off,
    }

    /// The world the decision reads.
    #[derive(Clone, Debug)]
    struct World {
        pref: Pref,
        granted: bool,
        up: bool,
        v6: bool,
        exit_addr: IpAddr,
        links: Vec<IpAddr>,
    }

    impl World {
        fn want(&self) -> Option<SplitInstalled> {
            if self.pref == Pref::Off || !self.granted || !self.up {
                return None;
            }
            let mut defaults = vec![(ip("0.0.0.0"), 0)];
            if self.v6 {
                defaults.push((ip("::"), 0));
            }
            match exit_plan(Capture::SplitDefault, &ExitInputs { defaults: &defaults, exit_underlay: Some(&[self.exit_addr]), bypass_ready: true }) {
                ExitPlan::Install(routes) => Some(SplitInstalled { exit: "dovm".into(), routes }),
                _ => None,
            }
        }
    }

    /// THE invariant, model-based: random sequences of what happens to a Mac
    /// using an exit node (the setting moved among dovm, granted and none,
    /// the grant revoked and given back, the exit's link down and up, its
    /// address and the links' addresses (direct, ICE, TURN) moving, IPv6
    /// served or not, a new network, the helper restarted or killed, the
    /// daemon restarted, the helper refusing requests, an older helper),
    /// each followed by one reconcile pass against a fake helper over an
    /// in-memory routing table. After every pass, `in_use` exactly when split
    /// routes stand; and whenever the helper answered, the table holds
    /// exactly the decision (no split route when it is none) and every
    /// address tunlion's own links use is pinned under a split route.
    /// Seeded; a failure names its seed and step.
    #[test]
    fn split_exit_routes_always_equal_the_decision() {
        let pool: Vec<IpAddr> = ["48.217.228.128", "46.62.187.220", "141.101.90.1", "74.125.250.129", "192.168.0.44", "100.101.1.2", "2606:4700::6810:1", "2001:db8::77"]
            .iter()
            .map(|s| ip(s))
            .collect();
        let exits = [ip("162.35.114.254"), ip("162.35.114.200")];
        let mut steps = 0;
        for seed in 1..=3000u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let mut mac = FakeMac::new();
            let mut last: Option<SplitInstalled> = None;
            let mut w = World { pref: Pref::Granted, granted: true, up: true, v6: false, exit_addr: exits[0], links: vec![pool[0]] };
            let mut prev_exact = false;
            for step in 0..40 {
                let event = rng.below(14);
                match event {
                    0 => w.pref = Pref::Dovm,
                    1 => w.pref = Pref::Off,
                    2 => w.pref = Pref::Granted,
                    3 => w.granted = !w.granted,
                    4 => w.up = !w.up,
                    5 => w.exit_addr = exits[rng.below(2) as usize],
                    6 => {
                        let a = pool[rng.below(pool.len() as u64) as usize];
                        if let Some(i) = w.links.iter().position(|x| *x == a) {
                            w.links.remove(i);
                        } else {
                            w.links.push(a);
                        }
                    }
                    7 => w.v6 = !w.v6,
                    8 => mac.network_change(),
                    9 => {
                        mac.session_ends();
                        last = None;
                    }
                    10 => {
                        mac.helper_killed_and_reopened();
                        last = None;
                    }
                    11 => mac.refuse = 1 + rng.below(3) as u32,
                    12 => {
                        // Another helper replaces this one: the session ends.
                        mac.session_ends();
                        last = None;
                        mac.predates = rng.below(8) == 0;
                    }
                    _ => {}
                }
                let answered = mac.refuse == 0 && !mac.predates;
                let want = w.want();
                let before = mac.changes;
                let exact_before = answered && prev_exact;
                let pass = split_pass(&mut mac, &mut last, want.clone());
                let halves = mac.halves();
                let at = format!("seed {seed} step {step} event {event}: {w:?} want {want:?} pass {pass:?} table {:?}", mac.table);
                assert_eq!(pass.in_use.is_some(), !halves.is_empty(), "in use exactly while split routes stand: {at}");
                if !halves.is_empty() && want.is_none() {
                    assert!(!answered, "a split route with the decision none: {at}");
                }
                // Whenever the helper answers: every wanted pin stands under a
                // split route. (A helper refusing both a pin and the take-down
                // cannot be helped; the next pass, answered, restores this.)
                if let (true, false, Some(wanted)) = (answered, halves.is_empty(), want.as_ref()) {
                    for b in &wanted.routes.bypass {
                        assert!(mac.has_off_dev(b), "{b} not pinned under a split route: {at}");
                    }
                }
                // A link moving (ICE, TURN, a direct endpoint) changes nothing
                // installed: tunlion's own sockets are bound, not listed, so
                // there is nothing to move and no blip.
                if event == 6 && exact_before {
                    assert_eq!(mac.changes, before, "a link moving changed the installed routes: {at}");
                }
                if answered {
                    match &want {
                        None => assert!(halves.is_empty(), "{at}"),
                        Some(wanted) => {
                            assert_eq!(halves, wanted.routes.capture, "{at}");
                            assert_eq!(pass.in_use.as_deref(), Some("dovm"), "{at}");
                            assert!(pass.error.is_none(), "{at}");
                        }
                    }
                }
                prev_exact = answered && pass.error.is_none();
                steps += 1;
            }
        }
        assert_eq!(steps, 3000 * 40);
    }

    /// A table that was never created reads as empty, not as a failure: a
    /// device with no exit route yet must still be able to install one.
    #[test]
    fn a_missing_exit_table_is_empty() {
        assert_eq!(exit_table_listing(false, "", "Error: ipv4: FIB table does not exist.\nDump terminated\n"), Ok(String::new()));
        assert_eq!(exit_table_listing(true, "throw 10.0.0.0/8\n", ""), Ok("throw 10.0.0.0/8\n".to_string()));
        assert!(exit_table_listing(false, "", "RTNETLINK answers: Operation not permitted").is_err());
    }

    #[test]
    fn linux_routing_is_read_back_from_ip() {
        let rules = "0:\tfrom all lookup local\n5181:\tfrom all fwmark 0x5182 lookup main\n5182:\tfrom all lookup 51820\n5182:\tfrom all lookup 51820\n32766:\tfrom all lookup main\n";
        let table = "default dev tunlion0 scope link\nthrow 10.0.0.0/8\nthrow 192.168.0.0/16\n";
        let p = parse_policy(rules, table);
        assert_eq!((p.exit_rules, p.underlay_rules), (2, 1), "a rule added twice counts twice");
        assert_eq!(p.routes, vec!["0.0.0.0/0", "throw 10.0.0.0/8", "throw 192.168.0.0/16"]);
        assert!(p.captures());
        assert_eq!(parse_policy("0:\tfrom all lookup local\n", ""), PolicyInstalled::default());
    }

    /// `ip`, in memory: rules by priority and the exit table, as the real
    /// commands change them.
    #[derive(Default)]
    struct FakeLinux {
        exit_rules: usize,
        underlay_rules: usize,
        routes: std::collections::BTreeSet<String>,
        fail: u32,
        runs: usize,
    }

    impl PolicyHost for FakeLinux {
        fn installed(&mut self) -> Result<PolicyInstalled, String> {
            Ok(PolicyInstalled { exit_rules: self.exit_rules, underlay_rules: self.underlay_rules, routes: self.routes.iter().cloned().collect() })
        }
        fn run(&mut self, plan: &[Vec<String>]) -> Result<(), String> {
            self.runs += 1;
            let mut failed = None;
            for step in plan {
                if self.fail > 0 {
                    self.fail -= 1;
                    failed = Some("RTNETLINK answers: Operation not permitted".to_string());
                    continue;
                }
                let w: Vec<&str> = step.iter().map(String::as_str).collect();
                match w.as_slice() {
                    ["rule", "add", .., "priority", p] if *p == EXIT_RULE_PRIORITY => self.exit_rules += 1,
                    ["rule", "add", .., "priority", p] if *p == UNDERLAY_RULE_PRIORITY => self.underlay_rules += 1,
                    ["rule", "del", "priority", p] if *p == EXIT_RULE_PRIORITY => self.exit_rules = self.exit_rules.saturating_sub(1),
                    ["rule", "del", "priority", p] if *p == UNDERLAY_RULE_PRIORITY => self.underlay_rules = self.underlay_rules.saturating_sub(1),
                    ["route", "replace", "throw", net, ..] => {
                        self.routes.insert(format!("throw {net}"));
                    }
                    ["route", "replace", net, "dev", ..] => {
                        self.routes.insert(net.to_string());
                    }
                    ["route", "flush", ..] => self.routes.clear(),
                    other => panic!("unexpected {other:?}"),
                }
            }
            failed.map_or(Ok(()), Err)
        }
    }

    /// THE Linux invariant, model-based: random sequences (the exit chosen
    /// or not, a link moving, a daemon killed and restarted with no memory,
    /// an exit rule added twice by hand or a crash, `ip` failing), each
    /// followed by one pass. After every pass that `ip` answered: the routing
    /// holds exactly the decision (one exit rule, one underlay rule, the
    /// table's default and throws; nothing at all when none), `captures`
    /// says so, and a link moving changes nothing. Seeded.
    #[test]
    fn linux_exit_routes_always_equal_the_decision() {
        let v4 = [(ip("0.0.0.0"), 0)];
        let exit = [ip("162.35.114.254")];
        let routes = match exit_plan(Capture::PolicyTable, &ExitInputs { defaults: &v4, exit_underlay: Some(&exit), bypass_ready: true }) {
            ExitPlan::Install(r) => r,
            other => panic!("{other:?}"),
        };
        let mut steps = 0;
        for seed in 1..=2000u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let mut ip_ = FakeLinux::default();
            let mut on = false;
            for step in 0..30 {
                let event = rng.below(6);
                match event {
                    0 => on = true,
                    1 => on = false,
                    2 => {} // a link moves: the plan does not read links
                    3 => {} // the daemon restarts: it remembers nothing, the kernel keeps all
                    4 => ip_.exit_rules += 1, // a stray rule (a crash between add and record)
                    _ => ip_.fail = 1 + rng.below(2) as u32,
                }
                let answered = ip_.fail == 0;
                let runs = ip_.runs;
                let want = on.then_some(&routes);
                let pass = policy_pass(&mut ip_, "tunlion0", want);
                let now = ip_.installed().unwrap();
                let at = format!("seed {seed} step {step} event {event}: on {on} pass {pass:?} now {now:?}");
                assert_eq!(pass.captures, now.captures(), "{at}");
                if answered {
                    assert_eq!(now, want.map(policy_expected).unwrap_or_default(), "{at}");
                    assert_eq!(pass.captures, on, "{at}");
                    assert!(pass.error.is_none(), "{at}");
                }
                if event == 2 && answered {
                    let again = ip_.runs;
                    let _ = policy_pass(&mut ip_, "tunlion0", want);
                    assert_eq!(ip_.runs, again, "a settled pass runs nothing: {at}");
                    let _ = runs;
                }
                steps += 1;
            }
        }
        assert_eq!(steps, 2000 * 30);
    }
}
