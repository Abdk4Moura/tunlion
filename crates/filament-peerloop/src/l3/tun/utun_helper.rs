//! The macOS network helper: the only part of tunlion that runs as root there.
//!
//! A utun, its addresses and its routes need root, and the daemon runs as the
//! user. The helper is a LaunchDaemon that does exactly this for ONE uid (the
//! one that installed it): create a utun, give it the overlay addresses, add or
//! remove routes on it, and pass the utun's descriptor to the daemon over a
//! Unix socket (SCM_RIGHTS). It holds no keys, and no state beyond the open
//! connection except the labels the upstream DNS settled as absent
//! ([`super::label_record`]). Packets, the inbound gate and every access
//! decision stay in the daemon, exactly as on Linux.
//!
//! The protocol is one request per line, one reply per line:
//!
//! ```text
//! open <overlay v6>/128 <mtu>   ->  ok <utunN>   (the descriptor rides this reply)
//! addr <overlay v4>/32          ->  ok
//! route add|del <prefix>        ->  ok
//! dns set <label> [<local name>] ->  ok
//! dns clear                     ->  ok
//! exit pin|unpin <prefix>       ->  ok
//! exit on 4|6|46                ->  ok
//! exit off                      ->  ok
//! exit check                    ->  ok
//! exit status                   ->  ok halves=<prefix,..|-> pins=<prefix,..|->
//! anything refused              ->  err <why>
//! ```
//!
//! `exit` carries this device's traffic to its exit node
//! (`crate::l3::exit_route::exit_plan` decides which routes; the daemon sends
//! `exit_route::helper_lines`). `exit pin` keeps one public host address
//! (`exit_route::pinnable`) or one private IPv4 range
//! (`exit_route::PRIVATE_V4`) on the ordinary path: a route through the
//! gateway of the system default route, which the HELPER reads itself
//! (`route -n get default`), never one the request names. `exit on` adds
//! the two halves of the default route of each family
//! (`exit_route::split_halves`) on this connection's utun. `exit off`
//! removes both; `exit check` moves the pins to a new default gateway (a
//! new network, sleep and wake); `exit status` answers what this session
//! has installed as the routing table holds it now ([`exit_status_line`]):
//! the helper is the one owner of that answer, and the daemon reads it
//! rather than remembering. All of it is the connection's, removed when
//! it ends; the pins are also recorded in [`EXIT_PINS`] so a helper killed
//! outright removes them when launchd starts it again.
//!
//! `dns set <label> [<alias>]` points the system resolver at the device-name
//! responder ([`crate::l3::dns::RESPONDER_V6`], on this connection's utun) for
//! AT MOST TWO domains, the mesh label and the owner's local mesh name: one volatile
//! dynamic-store key ([`DNS_KEY`]) with the responder as its only server and
//! those domains as its only match domains, and one ([`DNS_KEY_BARE`]) that
//! searches `b.<label>` (bare names). It writes no file, survives no reboot,
//! and is removed when the connection closes. Each domain must be a single
//! private label: never a public domain the upstream DNS answers for, a
//! special-use name, or a domain another resolver (a VPN) already claims.
//!
//! `open` comes first and once per connection; everything after it applies to
//! the utun that connection created, so a request cannot name an interface.
//! Closing the connection drops the helper's copy of the descriptor, and the
//! kernel removes the utun and its routes once the daemon's copy closes too.
//!
//! Parsing and validation are pure and tested on every platform; the socket,
//! the utun and the commands are the macOS shell below them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tunlion_access::Prefix;

/// launchd label, also the stem of the installed files.
pub const LABEL: &str = "autumated.tunlion.utun-helper";
/// Where the helper listens. Owned by the allowed uid, mode 0600.
pub const SOCKET: &str = "/var/run/autumated.tunlion.utun-helper.sock";
/// The installed (root-owned) helper binary.
pub const BINARY: &str = "/Library/PrivilegedHelperTools/autumated.tunlion.utun-helper";
/// The LaunchDaemon plist.
pub const PLIST: &str = "/Library/LaunchDaemons/autumated.tunlion.utun-helper.plist";

/// The Darwin notification (notify(3)) the helper posts once it holds
/// launchd's listening socket: the event a daemon waiting for it wakes on.
/// Anyone may post it; it only makes a daemon without an endpoint try to open
/// one.
pub const SERVING_NOTE: &str = "autumated.tunlion.utun-helper.serving";

/// The name of the helper's launchd socket, which it asks launchd for.
pub const LISTENER: &str = "Listener";

/// The launchd `Sockets` entry of the helper's plist: the socket the helper
/// listens on and who may connect to it. Pure.
pub fn launchd_sockets(owner: u32) -> String {
    format!(
        "  <key>Sockets</key>\n  <dict>\n    <key>{LISTENER}</key>\n    <dict>\n      \
         <key>SockPathName</key><string>{SOCKET}</string>\n      \
         <key>SockPathOwner</key><integer>{owner}</integer>\n      \
         <key>SockPathMode</key><integer>384</integer>\n    </dict>\n  </dict>\n"
    )
}

/// The helper's protocol and behaviour version, recorded in its plist at
/// install. Bump it ONLY when what the helper accepts or does changes; a
/// tunlion of another build with the same protocol needs no reinstall.
/// 1: `dns set <label>`. 2: `dns set <label> [<local name>]`, the DNS keys
/// removed on SIGTERM, and a long line refused without ending the session.
/// 3: the helper owns each utun for its connection's life: it removes the
/// interface and its routes when the connection ends, and every descriptor it
/// creates or hands over is close-on-exec. An older helper refuses what it
/// does not know (its parser is strict), so a newer request fails closed
/// there; the daemon then registers the label alone. 4: launchd holds the
/// socket (the plist's `Sockets`), so it exists and listens whenever the job
/// is loaded and a client never races the helper's start. 5: `exit` (split
/// default routes to an exit node, and host routes around them). 6: `exit
/// status` (the installed exit routes, read back), and replies longer than a
/// request.
pub const PROTOCOL: u32 = 6;

/// Where the helper records the exit pins it installed, so a helper that was
/// killed before it could remove them removes them at its next start. In
/// /var/run, so a reboot (which clears the routes too) clears it.
pub const EXIT_PINS: &str = "/var/run/autumated.tunlion.utun-helper.exit-pins";

/// The helper's reply reason for a request form it does not know. Every
/// protocol so far has sent exactly this, so a newer request to an older
/// helper is told apart from a refusal of its contents.
pub const UNKNOWN_REQUEST: &str = "unknown request";

/// A request the helper refused, with its reason as the helper sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub request: String,
    pub reason: String,
}

impl Refused {
    /// The helper does not know this request form (an older protocol).
    pub fn unknown_request(&self) -> bool {
        self.reason == UNKNOWN_REQUEST
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the network helper refused `{}`: {}", self.request, self.reason)
    }
}

impl std::error::Error for Refused {}

/// Longest request line accepted: longer than the longest valid request
/// (`dns set` with two 63-byte labels,
/// 135 bytes); a longer line gets an error reply, never the end of the session.
const MAX_LINE: usize = 160;
/// Shortest route prefix accepted, per family. Anything shorter is a default
/// route or one of its halves (`0.0.0.0/1` + `128.0.0.0/1`), which would
/// capture the traffic that carries the overlay.
const MIN_V4_LEN: u8 = 8;
const MIN_V6_LEN: u8 = 16;

/// The dynamic-store key `dns set` writes. One per helper (one session).
pub const DNS_KEY: &str = "State:/Network/Service/autumated.tunlion.utun-helper/DNS";
/// The second key: `b.<mesh>` as a searched match domain (bare names). macOS
/// puts a supplemental resolver's match domains on the search list unless
/// told not to, per resolver, and ignores its `SearchDomains`; so the mesh
/// (not searched) and `b.<mesh>` (searched, last) need one key each.
pub const DNS_KEY_BARE: &str = "State:/Network/Service/autumated.tunlion.utun-helper.bare/DNS";

/// A mesh name the helper may register: one DNS label passing
/// [`crate::l3::dns::mesh_name_problem`]. Fixed-size so a request stays `Copy`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsLabel {
    len: u8,
    buf: [u8; 63],
}

impl DnsLabel {
    pub fn new(s: &str) -> Result<DnsLabel, String> {
        if let Some(why) = crate::l3::dns::mesh_name_problem(s) {
            return Err(why);
        }
        // Exactly as given: the canonical form is the daemon's to send.
        if s != crate::l3::dns::canonical(s) {
            return Err("the mesh name must be sent lower-case, without a trailing dot".into());
        }
        let mut buf = [0u8; 63];
        buf[..s.len()].copy_from_slice(s.as_bytes());
        Ok(DnsLabel { len: s.len() as u8, buf })
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len as usize]).expect("validated ASCII")
    }
}

impl std::fmt::Debug for DnsLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// The domains one `dns set` names: the mesh label, and at most one more
/// (the local mesh name), different from it. Fixed-size so a request stays `Copy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsDomains {
    first: DnsLabel,
    second: Option<DnsLabel>,
}

impl DnsDomains {
    /// One or two labels, each valid, the two different.
    pub fn new(labels: &[&str]) -> Result<DnsDomains, String> {
        match labels {
            [a] => Ok(DnsDomains { first: DnsLabel::new(a)?, second: None }),
            [a, b] if a == b => Err("the two domains must differ".into()),
            [a, b] => Ok(DnsDomains { first: DnsLabel::new(a)?, second: Some(DnsLabel::new(b)?) }),
            _ => Err("dns set takes one or two domains".into()),
        }
    }

    /// The label first, then the local mesh name.
    pub fn labels(&self) -> Vec<DnsLabel> {
        std::iter::once(self.first).chain(self.second).collect()
    }

    /// The label, whose `b.<label>` is searched.
    pub fn first(&self) -> DnsLabel {
        self.first
    }
}

/// One parsed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Open { addr: Ipv6Addr, mtu: u32 },
    Addr(Ipv4Addr),
    Route { add: bool, net: Prefix },
    /// `Some`: route the domains to the responder; `None`: withdraw them.
    Dns(Option<DnsDomains>),
    Exit(ExitRequest),
}

/// One `exit` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitRequest {
    /// Keep this prefix on the ordinary path, through the default gateway.
    Pin(Prefix),
    Unpin(Prefix),
    /// The split default routes of these families on this connection's utun.
    On { v4: bool, v6: bool },
    /// Remove the split routes and every pin.
    Off,
    /// Re-pin to the current default gateway if it changed.
    Check,
    /// What this session has installed, as the routing table holds it.
    Status,
}

/// What `exit status` answers: the split halves this session's utun
/// carries and the pins that keep addresses off them, each as the routing
/// table holds it now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitStatus {
    pub halves: Vec<String>,
    pub pins: Vec<String>,
}

/// The `exit status` reply's text after `ok `. Pure.
pub fn exit_status_line(st: &ExitStatus) -> String {
    let list = |v: &[String]| if v.is_empty() { "-".to_string() } else { v.join(",") };
    format!("halves={} pins={}", list(&st.halves), list(&st.pins))
}

/// [`exit_status_line`] read back; strict. Pure.
pub fn parse_exit_status(text: &str) -> Result<ExitStatus, String> {
    let bad = || format!("not an exit status: {text:?}");
    let (h, p) = text.split_once(' ').ok_or_else(bad)?;
    let list = |v: &str| -> Result<Vec<String>, String> {
        if v == "-" {
            return Ok(Vec::new());
        }
        v.split(',').map(|x| x.parse::<Prefix>().map(|p| p.to_string())).collect()
    };
    Ok(ExitStatus {
        halves: list(h.strip_prefix("halves=").ok_or_else(bad)?)?,
        pins: list(p.strip_prefix("pins=").ok_or_else(bad)?)?,
    })
}

/// The longest reply a daemon reads: an `exit status` lists every pin.
const MAX_REPLY: usize = 16 * 1024;

/// How a pin leaves: through the default route's gateway, or straight out of
/// its interface when that route names none. Read from the system, never
/// from a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gateway {
    Via(String),
    Interface(String),
}

impl Gateway {
    /// The `route` arguments naming it.
    fn route_args(&self) -> Vec<String> {
        match self {
            Gateway::Via(g) => vec![g.clone()],
            Gateway::Interface(i) => vec!["-interface".into(), i.clone()],
        }
    }

    /// Does it leave through `dev`?
    pub fn through(&self, dev: &str) -> bool {
        matches!(self, Gateway::Interface(i) if i == dev)
    }
}

/// One installed exit pin: the prefix and the gateway it was pinned to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub net: Prefix,
    pub gw: Gateway,
}

/// The default route `route -n get [-inet6] default` prints: its gateway
/// (with any `%scope`), or its interface when the gateway is a link. `None`
/// when there is no default route, or the answer is not the default route
/// itself. `default` is `-net 0.0.0.0` with a zero mask, and a lookup with a
/// mask returns only a route of that mask or a shorter one (checked on macOS
/// 2026-12: `route -n get -net 198.18.0.0/16` passes over the /15 holding it
/// and answers the default), so the split halves (/1) never answer it; the
/// `destination` check keeps that true if it ever changed. Pure.
pub fn parse_route_get(text: &str) -> Option<Gateway> {
    let field = |k: &str| {
        text.lines()
            .filter_map(|l| l.trim().strip_prefix(k))
            .filter_map(|v| v.trim_start().strip_prefix(':'))
            .map(|v| v.trim().to_string())
            .find(|v| !v.is_empty())
    };
    if field("destination").is_some_and(|d| d != "default") {
        return None;
    }
    let iface = field("interface");
    match field("gateway") {
        Some(g) if g.split('%').next().is_some_and(|a| a.parse::<IpAddr>().is_ok()) => Some(Gateway::Via(g)),
        _ => iface.map(Gateway::Interface),
    }
}

/// The interface `route -n get default` names (the physical one, as the
/// split halves never answer it: [`parse_route_get`]). Pure.
pub fn parse_route_interface(text: &str) -> Option<String> {
    if parse_route_get(text).is_none() {
        return None;
    }
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("interface"))
        .filter_map(|v| v.trim_start().strip_prefix(':'))
        .map(|v| v.trim().to_string())
        .find(|v| !v.is_empty())
}

/// The `/sbin/route` arguments that add or delete one pin. Pure.
pub fn pin_route_args(add: bool, pin: &Pin) -> Vec<String> {
    let host = pin.net.len == if pin.net.addr.is_ipv4() { 32 } else { 128 };
    let mut args: Vec<String> = vec![
        "-q".into(),
        "-n".into(),
        if add { "add" } else { "delete" }.into(),
        if pin.net.addr.is_ipv4() { "-inet" } else { "-inet6" }.into(),
    ];
    if host {
        args.extend(["-host".to_string(), pin.net.addr.to_string()]);
    } else {
        args.extend(["-net".to_string(), pin.net.to_string()]);
    }
    args.extend(pin.gw.route_args());
    args
}

/// The pins that must move because the default gateway of their family is
/// now another one: (the old pin, the new). A family with no default route
/// now keeps its pins. Pure.
pub fn repins(pins: &[Pin], gw4: Option<&Gateway>, gw6: Option<&Gateway>) -> Vec<(Pin, Pin)> {
    pins.iter()
        .filter_map(|p| {
            let now = if p.net.addr.is_ipv4() { gw4 } else { gw6 }?;
            (*now != p.gw).then(|| (p.clone(), Pin { net: p.net, gw: now.clone() }))
        })
        .collect()
}

/// [`EXIT_PINS`]' text: one pin a line. Pure.
pub fn pins_record(pins: &[Pin]) -> String {
    pins.iter()
        .map(|p| match &p.gw {
            Gateway::Via(g) => format!("{} via {g}\n", p.net),
            Gateway::Interface(i) => format!("{} interface {i}\n", p.net),
        })
        .collect()
}

/// [`pins_record`] read back; a line that does not parse is skipped. Pure.
pub fn parse_pins_record(text: &str) -> Vec<Pin> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let [net, kind, gw] = w[..] else { return None };
            let net: Prefix = net.parse().ok()?;
            let gw = match kind {
                "via" => Gateway::Via(gw.to_string()),
                "interface" => Gateway::Interface(gw.to_string()),
                _ => return None,
            };
            Some(Pin { net, gw })
        })
        .collect()
}

/// May `net` be pinned? A public host address, or exactly one of the private
/// IPv4 ranges an exit route leaves local. Pure.
pub fn exit_pin_allowed(net: Prefix) -> bool {
    let host = net.len == if net.addr.is_ipv4() { 32 } else { 128 };
    (host && crate::l3::exit_route::pinnable(net.addr)) || crate::l3::exit_route::PRIVATE_V4.contains(&net.to_string().as_str())
}

/// Parse one request line (without its newline). Strict: exact token count,
/// canonical prefixes, nothing else.
pub fn parse(line: &str) -> Result<Request, String> {
    if line.len() > MAX_LINE {
        return Err("request too long".into());
    }
    let words: Vec<&str> = line.split(' ').collect();
    match words.as_slice() {
        ["open", cidr, mtu] => {
            let p: Prefix = cidr.parse()?;
            let IpAddr::V6(addr) = p.addr else {
                return Err("open takes the overlay IPv6 address".into());
            };
            if p.len != 128 {
                return Err("open takes a /128".into());
            }
            let mtu: u32 = mtu.parse().map_err(|_| format!("bad mtu {mtu}"))?;
            Ok(Request::Open { addr, mtu })
        }
        ["addr", cidr] => {
            let p: Prefix = cidr.parse()?;
            match p.addr {
                IpAddr::V4(a) if p.len == 32 => Ok(Request::Addr(a)),
                _ => Err("addr takes the overlay IPv4 address as a /32".into()),
            }
        }
        ["route", verb @ ("add" | "del"), cidr] => {
            let net: Prefix = cidr.parse()?;
            if masked(net) != net.addr {
                return Err(format!("{cidr} has host bits set"));
            }
            Ok(Request::Route { add: *verb == "add", net })
        }
        ["dns", "set", rest @ ..] if !rest.is_empty() => Ok(Request::Dns(Some(DnsDomains::new(rest)?))),
        ["dns", "clear"] => Ok(Request::Dns(None)),
        ["exit", verb @ ("pin" | "unpin"), cidr] => {
            let net: Prefix = cidr.parse()?;
            if masked(net) != net.addr {
                return Err(format!("{cidr} has host bits set"));
            }
            Ok(Request::Exit(if *verb == "pin" { ExitRequest::Pin(net) } else { ExitRequest::Unpin(net) }))
        }
        ["exit", "on", fam] => match *fam {
            "4" => Ok(Request::Exit(ExitRequest::On { v4: true, v6: false })),
            "6" => Ok(Request::Exit(ExitRequest::On { v4: false, v6: true })),
            "46" => Ok(Request::Exit(ExitRequest::On { v4: true, v6: true })),
            f => Err(format!("exit on takes 4, 6 or 46, not {f}")),
        },
        ["exit", "off"] => Ok(Request::Exit(ExitRequest::Off)),
        ["exit", "check"] => Ok(Request::Exit(ExitRequest::Check)),
        ["exit", "status"] => Ok(Request::Exit(ExitRequest::Status)),
        _ => Err(UNKNOWN_REQUEST.into()),
    }
}

/// The network address of `p` (host bits cleared).
fn masked(p: Prefix) -> IpAddr {
    match p.addr {
        IpAddr::V4(a) => {
            let m = if p.len == 0 { 0 } else { u32::MAX << (32 - p.len) };
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = if p.len == 0 { 0 } else { u128::MAX << (128 - p.len) };
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

/// Do two prefixes share any address? Families never overlap.
fn overlaps(a: Prefix, b: Prefix) -> bool {
    Prefix { addr: a.addr, len: a.len.min(b.len) }.contains(b.addr)
}

fn overlay_v6() -> Prefix {
    filament_overlay::prefix_cidr().parse().expect("overlay prefix")
}

fn overlay_v4() -> Prefix {
    filament_overlay::prefix_v4_cidr().parse().expect("overlay v4 prefix")
}

/// Address space a route may use without the installer's allowlist: the
/// overlay, RFC 1918, shared address space (100.64/10) and IPv6 ULA. A route
/// into public space would capture every local user's traffic to it.
fn private_prefixes() -> [Prefix; 5] {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]
        .map(|s| s.parse().expect("built-in prefix"))
}

/// Is all of `net` inside `outer`?
fn within(net: Prefix, outer: Prefix) -> bool {
    outer.len <= net.len && outer.contains(net.addr)
}

/// What the host already has, minus what this connection itself owns.
pub struct Host<'a> {
    /// Every interface's addresses and IPv4 subnets (`gate::interface_addrs`).
    pub addrs: &'a [IpAddr],
    pub subnets: &'a [Prefix],
    /// The routing table: each route and its interface ([`parse_routes`]).
    pub routes: &'a [(Prefix, String)],
    /// Addresses this connection put on its own utun.
    pub own: &'a [IpAddr],
    /// Exit pins this connection installed (through the default gateway).
    pub own_pins: &'a [Prefix],
    /// This connection's utun, once open.
    pub own_if: Option<&'a str>,
    /// Public prefixes the installer allowed (root-owned, from the plist).
    pub allow: &'a [Prefix],
    /// The installer allowed exit nodes (`--allow-exit` in the plist): only
    /// then may a session capture all traffic (`exit on`) or pin around it.
    pub allow_exit: bool,
    /// For `dns set`: the domains other resolvers already handle
    /// ([`parse_resolver_domains`]), and what the upstream DNS says about
    /// each requested domain, in request order.
    pub resolver_domains: &'a [String],
    pub upstream: [crate::l3::dns::Upstream; 2],
}

impl Host<'_> {
    /// The first address, subnet or route held by something other than this
    /// connection that `net` would overlap. Default routes do not count; the
    /// host routes macOS adds for our own addresses do not either.
    fn foreign_overlap(&self, net: Prefix) -> Option<String> {
        let mine = |a: &IpAddr| self.own.contains(a);
        if let Some(a) = self.addrs.iter().filter(|a| !mine(*a)).find(|a| net.contains(**a)) {
            return Some(format!("{a} on another interface"));
        }
        if let Some(s) = self.subnets.iter().filter(|s| !mine(&s.addr)).find(|s| overlaps(net, **s)) {
            return Some(format!("{}/{} on another interface", masked(*s), s.len));
        }
        self.routes
            .iter()
            .filter(|(r, dev)| r.len > 0 && Some(dev.as_str()) != self.own_if && !self.own_pins.contains(r))
            .filter(|(r, _)| !(r.len == if r.addr.is_ipv4() { 32 } else { 128 } && mine(&r.addr)))
            .find(|(r, _)| overlaps(net, *r))
            .map(|(r, dev)| format!("the existing route {}/{} via {dev}", masked(*r), r.len))
    }
}

/// Parse `netstat -rnW` into (prefix, interface) pairs, STRICTLY: the helper
/// decides on this table, so an unreadable one refuses the request rather
/// than passing every overlap check.
///
/// macOS abbreviates IPv4 destinations: `10.20/16` is 10.20.0.0/16,
/// `192.168.64` (no length) is the /24 its octets imply, four octets are a
/// host. Scopes (`%en0`) are dropped. Inside the `Internet:` and
/// `Internet6:` sections every line but the column header and `default`
/// routes must parse; the interface column is found from that header. Both
/// sections and a loopback route on lo0 must be present.
pub fn parse_routes(netstat: &str) -> Result<Vec<(Prefix, String)>, String> {
    fn dest(d: &str) -> Option<Prefix> {
        let (a, len) = match d.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
            None => (d, None),
        };
        let a = a.split('%').next()?;
        if a.contains(':') {
            return Prefix::new(IpAddr::V6(a.parse().ok()?), len.unwrap_or(128));
        }
        let octets: Vec<u8> = a.split('.').map(|o| o.parse().ok()).collect::<Option<_>>()?;
        if octets.is_empty() || octets.len() > 4 {
            return None;
        }
        let mut full = [0u8; 4];
        full[..octets.len()].copy_from_slice(&octets);
        let implied = if octets.len() == 4 { 32 } else { 8 * octets.len() as u8 };
        Prefix::new(IpAddr::V4(Ipv4Addr::from(full)), len.unwrap_or(implied))
    }
    let mut routes = Vec::new();
    let (mut v4, mut v6) = (false, false);
    // (inside a section, the Netif column once its header is seen)
    let mut section: Option<Option<usize>> = None;
    for line in netstat.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        match line.trim() {
            "Internet:" => {
                v4 = true;
                section = Some(None);
                continue;
            }
            "Internet6:" => {
                v6 = true;
                section = Some(None);
                continue;
            }
            "" => continue,
            _ => {}
        }
        let Some(netif) = section else { continue };
        if t.first() == Some(&"Destination") {
            let i = t.iter().position(|c| *c == "Netif").ok_or_else(|| format!("no Netif column in {line:?}"))?;
            section = Some(Some(i));
            continue;
        }
        let i = netif.ok_or_else(|| format!("route line before the column header: {line:?}"))?;
        if t.first() == Some(&"default") {
            continue;
        }
        let p = t.first().and_then(|d| dest(d)).ok_or_else(|| format!("unparseable route: {line:?}"))?;
        let dev = t.get(i).ok_or_else(|| format!("route without an interface: {line:?}"))?;
        routes.push((p, dev.to_string()));
    }
    if !(v4 && v6) {
        return Err("the routing table lacks its Internet or Internet6 section".into());
    }
    if !routes.iter().any(|(p, d)| d == "lo0" && p.addr.is_loopback()) {
        return Err("the routing table has no loopback route".into());
    }
    Ok(routes)
}

/// May `req` run now? `opened` is whether this connection already has a utun.
/// Pure: the helper's whole policy.
pub fn validate(req: &Request, opened: bool, host: &Host) -> Result<(), String> {
    match req {
        Request::Open { .. } if opened => return Err("already open".into()),
        Request::Open { .. } => {}
        _ if !opened => return Err("open first".into()),
        _ => {}
    }
    match *req {
        Request::Open { addr, mtu } => {
            if !overlay_v6().contains(IpAddr::V6(addr)) {
                return Err(format!("{addr} is not an overlay address"));
            }
            if !(1280..=9000).contains(&mtu) {
                return Err(format!("mtu {mtu} out of range 1280-9000"));
            }
            if host.addrs.contains(&IpAddr::V6(addr)) {
                return Err(format!("{addr} is already on another interface"));
            }
        }
        Request::Addr(a) => {
            if !overlay_v4().contains(IpAddr::V4(a)) {
                return Err(format!("{a} is not an overlay address"));
            }
            if host.addrs.contains(&IpAddr::V4(a)) && !host.own.contains(&IpAddr::V4(a)) {
                return Err(format!("{a} is already on another interface"));
            }
        }
        Request::Route { net, .. } => {
            let min = if net.addr.is_ipv4() { MIN_V4_LEN } else { MIN_V6_LEN };
            if net.len < min {
                return Err(format!("{net} is a default route or wider than /{min}"));
            }
            if let Some(s) = tunlion_access::net::special_prefixes().into_iter().find(|s| overlaps(net, *s)) {
                return Err(format!("{net} overlaps reserved {s}"));
            }
            let permitted = within(net, overlay_v6())
                || within(net, overlay_v4())
                || private_prefixes().into_iter().chain(host.allow.iter().copied()).any(|p| within(net, p));
            if !permitted {
                return Err(format!("{net} is public address space and not in the installed allowlist"));
            }
            if let Some(other) = host.foreign_overlap(net) {
                return Err(format!("{net} overlaps {other}"));
            }
        }
        Request::Exit(ExitRequest::Pin(_) | ExitRequest::On { .. }) if !host.allow_exit => {
            return Err("exit nodes were not allowed when the network helper was installed; refresh it: tunlion up --install".into());
        }
        Request::Exit(ExitRequest::Pin(net) | ExitRequest::Unpin(net)) => {
            if !exit_pin_allowed(net) {
                return Err(format!("{net} is neither a public host address nor a private range an exit route leaves local"));
            }
        }
        Request::Exit(_) => {}
        Request::Dns(None) => {}
        Request::Dns(Some(domains)) => {
            for (label, upstream) in domains.labels().iter().zip(host.upstream) {
                let l = label.as_str();
                // Fail closed: only a name the upstream DNS says does not
                // exist, now or within `label_record::SETTLED_FOR_SECS`.
                match upstream {
                    crate::l3::dns::Upstream::Absent => {}
                    crate::l3::dns::Upstream::Resolves => return Err(format!("{l} is a public domain")),
                    crate::l3::dns::Upstream::Unknown => return Err(format!("could not check that {l} is not a public domain")),
                }
                if let Some(d) = crate::l3::dns::domain_taken(l, host.resolver_domains) {
                    return Err(format!("this host already resolves {d} (a search domain or another resolver's domain)"));
                }
            }
        }
    }
    Ok(())
}

/// Every domain `scutil --dns` lists, for every resolver: match domains
/// (`domain : x`) and search domains (`search domain[n] : x`), lower-case,
/// without a trailing dot, EXCEPT our own: a resolver whose nameserver is the
/// device-name responder is ours (a crashed daemon's leftover included), and
/// so is its domain where it appears on the search list. Pure.
pub fn parse_resolver_domains(scutil_dns: &str) -> Vec<String> {
    let responder = crate::l3::dns::RESPONDER_V6.to_string();
    let value = |l: &str| l.split_once(':').map(|(_, v)| crate::l3::dns::canonical(v)).filter(|d| !d.is_empty());
    // Per resolver block: (domains, search domains, ours).
    let mut blocks: Vec<(Vec<String>, Vec<String>, bool)> = Vec::new();
    for line in scutil_dns.lines().map(str::trim) {
        if line.starts_with("resolver #") || blocks.is_empty() {
            blocks.push((Vec::new(), Vec::new(), false));
        }
        let b = blocks.last_mut().expect("one block");
        if line.starts_with("search domain") {
            b.1.extend(value(line));
        } else if line.starts_with("domain") {
            b.0.extend(value(line));
        } else if line.starts_with("nameserver") && value(line).as_deref() == Some(responder.as_str()) {
            b.2 = true;
        }
    }
    let ours: Vec<String> = blocks.iter().filter(|b| b.2).flat_map(|b| b.0.clone()).collect();
    let mut out: Vec<String> = blocks
        .into_iter()
        .filter(|b| !b.2)
        .flat_map(|(d, s, _)| d.into_iter().chain(s))
        .filter(|d| !ours.contains(d))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Where the mesh domain sits in the system search list: after every
/// service's own domains (lower orders are tried first), so a bare name the
/// host's networks know keeps resolving there.
pub const SEARCH_ORDER: u32 = 2_000_000;

/// The `scutil` script for a `dns` request: write [`DNS_KEY`] with the
/// responder as the only server and the requested domains as the only match
/// domains, and [`DNS_KEY_BARE`] searching `b.<label>`, last; or remove both.
/// Pure.
pub fn dns_script(domains: Option<DnsDomains>) -> String {
    match domains {
        Some(d) => format!(
            "d.init\nd.add ServerAddresses * {r}\nd.add SupplementalMatchDomains * {m}\nd.add SupplementalMatchDomainsNoSearch # 1\nset {DNS_KEY}\n\
             d.init\nd.add ServerAddresses * {r}\nd.add SupplementalMatchDomains * {b}\nd.add SearchOrder # {SEARCH_ORDER}\nset {DNS_KEY_BARE}\nquit\n",
            r = crate::l3::dns::RESPONDER_V6,
            m = d.labels().iter().map(|l| l.as_str()).collect::<Vec<_>>().join(" "),
            b = crate::l3::dns::bare_domain(d.first().as_str())
        ),
        None => format!("remove {DNS_KEY}\nremove {DNS_KEY_BARE}\nquit\n"),
    }
}

/// What scutil's stdout complains about, minus "No such key" (removing a key
/// that is already gone). Pure.
pub fn scutil_complaints(stdout: &str) -> Vec<String> {
    stdout.lines().map(str::trim).filter(|l| !l.is_empty() && *l != "No such key").map(str::to_string).collect()
}

/// A reply on one line: the protocol is one reply per request. Pure.
pub fn one_line(s: &str) -> String {
    s.split(['\n', '\r']).map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("; ")
}

/// Only the uid the helper was installed for may connect. Not root either:
/// a root daemon creates its own utun and never needs the helper.
pub fn peer_allowed(peer_uid: Option<u32>, owner: u32) -> bool {
    peer_uid == Some(owner) && owner != 0
}

/// The helper serves ONE session (one utun) at a time. A second connection
/// waits up to `wait` for the first to end (a daemon reopening its overlay
/// closes the old session just before), then is refused.
pub struct Slot {
    busy: std::sync::Mutex<bool>,
    freed: std::sync::Condvar,
}

/// Holds the slot; dropping it frees the slot.
pub struct SlotGuard<'a>(&'a Slot);

impl Slot {
    pub const fn new() -> Slot {
        Slot { busy: std::sync::Mutex::new(false), freed: std::sync::Condvar::new() }
    }

    pub fn take(&self, wait: std::time::Duration) -> Option<SlotGuard<'_>> {
        let busy = self.busy.lock().unwrap_or_else(|p| p.into_inner());
        let (mut busy, _) = self
            .freed
            .wait_timeout_while(busy, wait, |b| *b)
            .unwrap_or_else(|p| p.into_inner());
        if *busy {
            return None;
        }
        *busy = true;
        Some(SlotGuard(self))
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(|p| p.into_inner()) = false;
        self.0.freed.notify_all();
    }
}

/// One utun the helper created for one connection: its name, the addresses
/// put on it and the routes pointed at it. The helper owns this lease; it
/// lives exactly as long as the connection that opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub conn: u64,
    pub name: String,
    pub addrs: Vec<IpAddr>,
    pub routes: Vec<Prefix>,
    /// Exit pins: routes through the default gateway, not on the utun.
    pub pins: Vec<Pin>,
    /// Prefixes asked to be pinned that another route already kept local:
    /// not ours to remove, but reported by `exit status` while they stand.
    pub covered: Vec<Prefix>,
}

/// What `exit status` answers for one lease, from the routing table as it
/// is now: the split halves it added that its utun still carries, and its
/// pins (and covered prefixes) that a route off its utun still holds. Pure.
pub fn exit_status_of(lease: &Lease, table: &[(Prefix, String)]) -> ExitStatus {
    let on = |p: &Prefix, here: bool| table.iter().any(|(r, d)| r == p && (d == &lease.name) == here);
    let mut pins: Vec<String> =
        lease.pins.iter().map(|p| p.net).chain(lease.covered.iter().copied()).filter(|p| on(p, false)).map(|p| p.to_string()).collect();
    pins.sort();
    pins.dedup();
    ExitStatus {
        halves: crate::l3::exit_route::split_halves(true, true)
            .into_iter()
            .filter(|h| {
                let p: Prefix = h.parse().expect("built-in half");
                lease.routes.contains(&p) && on(&p, true)
            })
            .collect(),
        pins,
    }
}

/// The helper's single owner of every utun it creates. A lease belongs to the
/// connection that opened it. When that connection ends the lease is retired
/// and must be torn down before another interface is admitted.
#[derive(Debug, Default)]
pub struct Ownership {
    next_conn: u64,
    live: Option<Lease>,
    retired: Vec<Lease>,
}

impl Ownership {
    pub const fn new() -> Self {
        Ownership { next_conn: 1, live: None, retired: Vec::new() }
    }

    /// A fresh connection id.
    pub fn connect(&mut self) -> u64 {
        let c = self.next_conn;
        self.next_conn += 1;
        c
    }

    pub fn live(&self) -> Option<&Lease> {
        self.live.as_ref()
    }

    pub fn live_for(&self, conn: u64) -> Option<&Lease> {
        self.live.as_ref().filter(|l| l.conn == conn)
    }

    /// Leases whose connection ended and whose interface is still to remove.
    pub fn retired(&self) -> Vec<Lease> {
        self.retired.clone()
    }

    pub fn open(&mut self, conn: u64, name: &str, addr: IpAddr) -> Result<(), String> {
        if let Some(l) = &self.live {
            return Err(if l.conn == conn { "already open".into() } else { "another connection owns the utun".into() });
        }
        if let Some(old) = self.retired.iter().find(|l| l.addrs.contains(&addr)) {
            return Err(format!("the previous utun {} holding {addr} was not removed", old.name));
        }
        self.live = Some(Lease { conn, name: name.to_string(), addrs: vec![addr], routes: Vec::new(), pins: Vec::new(), covered: Vec::new() });
        Ok(())
    }

    fn owner(&mut self, conn: u64) -> Result<&mut Lease, String> {
        match self.live.as_mut() {
            Some(l) if l.conn == conn => Ok(l),
            Some(_) => Err("this connection does not own the utun".into()),
            None => Err("open first".into()),
        }
    }

    pub fn add_addr(&mut self, conn: u64, addr: IpAddr) -> Result<(), String> {
        let l = self.owner(conn)?;
        if !l.addrs.contains(&addr) {
            l.addrs.push(addr);
        }
        Ok(())
    }

    pub fn add_route(&mut self, conn: u64, net: Prefix) -> Result<(), String> {
        let l = self.owner(conn)?;
        if !l.routes.contains(&net) {
            l.routes.push(net);
        }
        Ok(())
    }

    pub fn del_route(&mut self, conn: u64, net: Prefix) -> Result<(), String> {
        let l = self.owner(conn)?;
        let before = l.routes.len();
        l.routes.retain(|r| *r != net);
        if l.routes.len() == before {
            return Err(format!("{net} was not added by this connection"));
        }
        Ok(())
    }

    pub fn add_pin(&mut self, conn: u64, pin: Pin) -> Result<(), String> {
        let l = self.owner(conn)?;
        l.pins.retain(|p| p.net != pin.net);
        l.pins.push(pin);
        Ok(())
    }

    /// `net` was asked to be pinned and another route already holds it
    /// (`true`), or it is no longer asked (`false`).
    pub fn cover(&mut self, conn: u64, net: Prefix, on: bool) -> Result<(), String> {
        let l = self.owner(conn)?;
        l.covered.retain(|p| *p != net);
        if on {
            l.covered.push(net);
        }
        Ok(())
    }

    /// Stop owning the pin on `net`; the pin, if this connection had one.
    pub fn take_pin(&mut self, conn: u64, net: Prefix) -> Result<Option<Pin>, String> {
        let l = self.owner(conn)?;
        let at = l.pins.iter().position(|p| p.net == net);
        Ok(at.map(|i| l.pins.remove(i)))
    }

    /// Every pin the helper still owns, live and retired: what [`EXIT_PINS`]
    /// records.
    pub fn all_pins(&self) -> Vec<Pin> {
        self.live.iter().chain(&self.retired).flat_map(|l| l.pins.clone()).collect()
    }

    /// The connection ended: its lease stops being live and is returned for
    /// teardown, so its interface and routes are removed before anything else
    /// can claim them.
    pub fn retire(&mut self, conn: u64) -> Option<Lease> {
        if !self.live.as_ref().is_some_and(|l| l.conn == conn) {
            return None;
        }
        let lease = self.live.take().expect("checked live");
        self.retired.push(lease.clone());
        Some(lease)
    }

    /// Every lease the helper still owns, for teardown at process exit.
    pub fn retire_all(&mut self) -> Vec<Lease> {
        let mut all: Vec<Lease> = self.retired.drain(..).collect();
        if let Some(live) = self.live.take() {
            all.push(live);
        }
        all
    }

    /// The interface and routes of `name` are gone.
    pub fn retired_done(&mut self, name: &str) {
        self.retired.retain(|l| l.name != name);
    }
}

/// The live interface and routing state a retired lease's cleanup reads and
/// changes. The macOS helper runs it against `ifconfig`, `route` and `netstat`;
/// tests run it against an in-memory table.
trait LeaseHost {
    /// The addresses on `dev`, or `None` when `dev` does not exist.
    fn interface_addrs(&mut self, dev: &str) -> Result<Option<Vec<IpAddr>>, String>;
    fn routes(&mut self) -> Result<Vec<(Prefix, String)>, String>;
    fn remove_addr(&mut self, dev: &str, addr: IpAddr) -> Result<(), String>;
    fn remove_route(&mut self, dev: &str, net: Prefix) -> Result<(), String>;
    fn destroy(&mut self, dev: &str) -> Result<(), String>;
    fn remove_pin(&mut self, pin: &Pin) -> Result<(), String>;
}

/// An address the kernel puts on a utun by itself: IPv6 link-local and
/// multicast. Anything else left on the old interface is foreign state.
fn kernel_managed_addr(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(v6) if v6.is_unicast_link_local() || v6.is_multicast())
}

/// Remove what a retired lease still owns on its old utun, verify the addresses
/// and routes are released, then destroy the interface only when no foreign
/// state or live lease makes that unsafe. A held descriptor can keep the
/// interface alive and make `destroy` fail; that is best effort once its state
/// is gone, while real removal or verification failures are returned.
/// Is any split exit half (`exit_route::split_halves`) in this routing table?
/// Pure.
pub fn split_routes_present(table: &[(Prefix, String)]) -> bool {
    let halves: Vec<Prefix> = crate::l3::exit_route::split_halves(true, true).iter().map(|h| h.parse().expect("built-in half")).collect();
    table.iter().any(|(r, _)| halves.contains(r))
}

fn cleanup_lease(host: &mut impl LeaseHost, lease: &Lease, live: Option<&Lease>) -> Result<(), String> {
    // The split exit halves first and unconditionally: left on a utun no one
    // reads they are a Mac with no internet, whatever else the cleanup finds.
    // A half that will not go takes the interface with it.
    let live_here = live.is_some_and(|l| l.name == lease.name);
    let halves: Vec<Prefix> = crate::l3::exit_route::split_halves(true, true)
        .iter()
        .map(|h| h.parse().expect("built-in half"))
        .filter(|h| lease.routes.contains(h))
        .collect();
    let mut half_stuck = false;
    if !live_here {
        for h in &halves {
            if let Err(e) = host.remove_route(&lease.name, *h) {
                eprintln!("could not remove the exit route {h} from {}: {e}", lease.name);
                half_stuck = true;
            }
        }
    }
    let utun = cleanup_utun(host, lease, live);
    if half_stuck {
        if let Err(e) = host.destroy(&lease.name) {
            eprintln!("could not destroy {} to take its exit routes with it: {e}", lease.name);
        }
    }
    // The exit pins after the utun's routes: with the split routes gone first,
    // nothing is captured while the pins go. A pin left behind routes one
    // address the ordinary way, so it is logged, never a reason to keep the
    // lease (which would block the next `open`).
    // A pin the live session also holds is its own now, not this lease's.
    for pin in lease.pins.iter().filter(|p| !live.is_some_and(|l| l.pins.iter().any(|q| q.net == p.net))) {
        if let Err(e) = host.remove_pin(pin) {
            eprintln!("could not remove the exit pin {}: {e}", pin.net);
        }
    }
    utun
}

fn cleanup_utun(host: &mut impl LeaseHost, lease: &Lease, live: Option<&Lease>) -> Result<(), String> {
    if live.is_some_and(|l| l.name == lease.name) {
        return Err(format!("retired utun {} is now owned by a live connection", lease.name));
    }
    let before_addrs = host.interface_addrs(&lease.name)?;
    let before_routes = host.routes()?;
    let owned_addrs: Vec<IpAddr> = match &before_addrs {
        Some(cur) => lease.addrs.iter().copied().filter(|a| cur.contains(a)).collect(),
        None => Vec::new(),
    };
    let owned_routes: Vec<Prefix> = lease
        .routes
        .iter()
        .copied()
        .filter(|net| before_routes.iter().any(|(r, dev)| r == net && dev == &lease.name))
        .collect();
    if owned_addrs.is_empty() && owned_routes.is_empty() {
        // The interface is gone, or it no longer holds anything this lease put
        // there. Either way it is released; never delete an unverified identity.
        return Ok(());
    }
    for addr in &owned_addrs {
        host.remove_addr(&lease.name, *addr)?;
    }
    for net in &owned_routes {
        host.remove_route(&lease.name, *net)?;
    }
    let after_addrs = host.interface_addrs(&lease.name)?;
    let after_routes = host.routes()?;
    if let Some(addr) = after_addrs.as_ref().and_then(|cur| lease.addrs.iter().find(|a| cur.contains(a))) {
        return Err(format!("{addr} is still on {}", lease.name));
    }
    if let Some((net, _)) = after_routes.iter().find(|(r, dev)| dev == &lease.name && lease.routes.contains(r)) {
        return Err(format!("route {net} is still on {}", lease.name));
    }
    // Destruction is only safe when an owned address proved this is the old
    // interface and nothing foreign remains on it.
    let Some(addrs) = after_addrs else { return Ok(()); };
    if owned_addrs.is_empty() {
        return Ok(());
    }
    let foreign_addr = addrs.into_iter().any(|a| !kernel_managed_addr(a));
    let foreign_route = after_routes.iter().any(|(r, dev)| dev == &lease.name && !kernel_managed_addr(r.addr));
    if foreign_addr || foreign_route {
        return Ok(());
    }
    if let Err(e) = host.destroy(&lease.name) {
        eprintln!("could not destroy {} after releasing its addresses and routes: {e}", lease.name);
    }
    Ok(())
}

/// Wrap a descriptor the daemon or helper just received or opened, with
/// FD_CLOEXEC set on it: no exec child (a shell, a command, an adb server)
/// may inherit it and keep the utun alive after the daemon is gone.
#[cfg(unix)]
pub(crate) fn owned_fd_cloexec(raw: std::os::fd::RawFd) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}

/// One protocol line, byte by byte (lines are tiny); both ends read with it.
/// `None` when the connection ends, `Some(Err)` for a line that is too long
/// or not UTF-8 (read to its end and refused, so the session and its overlay
/// carry on).
#[cfg(unix)]
fn read_line(s: &mut impl std::io::Read) -> Option<Result<String, String>> {
    read_line_max(s, MAX_LINE)
}

/// [`read_line`] with its bound: a request's, or a reply's ([`MAX_REPLY`]).
#[cfg(unix)]
fn read_line_max(s: &mut impl std::io::Read, max: usize) -> Option<Result<String, String>> {
    let mut line = Vec::new();
    let mut too_long = false;
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(1) if b[0] == b'\n' && too_long => return Some(Err(format!("request longer than {max} bytes"))),
            Ok(1) if b[0] == b'\n' => return Some(String::from_utf8(line).map_err(|_| "request is not UTF-8".to_string())),
            Ok(1) if line.len() < max => line.push(b[0]),
            Ok(1) => too_long = true,
            _ => return None,
        }
    }
}

/// What `open` gave the daemon: the utun's descriptor and name, and the end
/// of the helper session that owns that utun.
#[cfg(unix)]
pub struct Opened {
    pub fd: std::os::fd::OwnedFd,
    pub name: String,
    pub session_end: SessionEnd,
}

/// The end of one helper session, as the utun it created sees it: the helper
/// owns that utun, its addresses, routes and DNS keys for exactly the
/// session's life (protocol 3), so the end of the session is the end of the
/// endpoint, whoever ended it.
#[cfg(unix)]
#[derive(Clone)]
pub struct SessionEnd(tokio::sync::watch::Receiver<()>);

#[cfg(all(unix, test))]
impl Opened {
    /// An `open` answer whose session never ends, for a fake helper.
    pub fn unended(fd: std::os::fd::OwnedFd, name: &str) -> Opened {
        let (end, session_end) = tokio::sync::watch::channel(());
        std::mem::forget(end);
        Opened { fd, name: name.to_string(), session_end: SessionEnd(session_end) }
    }
}

#[cfg(unix)]
impl SessionEnd {
    /// Resolves once the session has ended.
    pub async fn ended(&self) {
        let mut end = self.0.clone();
        while end.changed().await.is_ok() {}
    }
}

/// The daemon's side of one helper session, from `open` on. One thread
/// reads the connection for the session's whole life, so its end is seen the
/// moment it happens, idle or not: each reply line goes to the request
/// waiting for it, and the end of the connection, whoever ended it, ends the
/// thread and with it the session's [`SessionEnd`].
#[cfg(unix)]
pub struct HelperSession {
    stream: std::os::unix::net::UnixStream,
    replies: std::sync::mpsc::Receiver<Result<String, String>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl HelperSession {
    /// Ask the helper on `stream` for a utun carrying `cidr` and keep the
    /// session that owns it.
    pub fn open(stream: std::os::unix::net::UnixStream, cidr: &str, mtu: u32) -> anyhow::Result<(Opened, HelperSession)> {
        use std::io::Write;
        (&stream).write_all(format!("open {cidr} {mtu}\n").as_bytes())?;
        let (reply, fd) = recv_with_fd(&stream)?;
        let name = reply
            .strip_prefix("ok ")
            .ok_or_else(|| anyhow::anyhow!("the network helper refused: {}", reply.trim_start_matches("err ")))?
            .to_string();
        let fd = fd.ok_or_else(|| anyhow::anyhow!("the network helper sent no descriptor"))?;
        let (end, session_end) = tokio::sync::watch::channel(());
        let (tx, replies) = std::sync::mpsc::channel();
        let mut incoming = stream.try_clone()?;
        let reader = std::thread::Builder::new().name("utun-helper-session".into()).spawn(move || {
            let _end = end;
            while let Some(line) = read_line_max(&mut incoming, MAX_REPLY) {
                if tx.send(line).is_err() {
                    return;
                }
            }
        })?;
        Ok((Opened { fd, name, session_end: SessionEnd(session_end) }, HelperSession { stream, replies, reader: Some(reader) }))
    }

    /// One `addr` / `route` / `dns` / `exit` request and the helper's answer
    /// to it: the text after `ok` (empty for a bare `ok`), or the refusal.
    pub fn request(&mut self, req: &str) -> anyhow::Result<String> {
        use std::io::Write;
        self.stream.write_all(format!("{req}\n").as_bytes())?;
        let reply = self
            .replies
            .recv()
            .map_err(|_| anyhow::anyhow!("the network helper closed the connection"))?
            .map_err(|e| anyhow::anyhow!("the network helper's reply: {e}"))?;
        match reply.as_str() {
            "ok" => Ok(String::new()),
            r if r.starts_with("ok ") => Ok(r["ok ".len()..].to_string()),
            r => Err(Refused { request: req.to_string(), reason: r.trim_start_matches("err ").to_string() }.into()),
        }
    }
}

/// Ending the session from our side (a reopen replacing it) ends the
/// connection, which ends the reader.
#[cfg(unix)]
impl Drop for HelperSession {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// One `sendmsg` carrying `data` and `fd` as SCM_RIGHTS.
#[cfg(all(unix, any(target_os = "macos", test)))]
fn send_with_fd(s: &std::os::unix::net::UnixStream, data: &[u8], fd: std::os::fd::RawFd) -> std::io::Result<()> {
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<std::os::fd::RawFd>() as u32) } as usize;
    let mut cbuf = vec![0u8; space];
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<std::os::fd::RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut std::os::fd::RawFd, fd);
    }
    if unsafe { libc::sendmsg(std::os::fd::AsRawFd::as_raw_fd(s), &msg, 0) } as usize != data.len() {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Read the `open` reply: its line and, with `ok`, the descriptor.
#[cfg(unix)]
fn recv_with_fd(s: &std::os::unix::net::UnixStream) -> anyhow::Result<(String, Option<std::os::fd::OwnedFd>)> {
    let mut data = [0u8; MAX_LINE];
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<std::os::fd::RawFd>() as u32) } as usize;
    let mut cbuf = vec![0u8; space];
    let mut iov = libc::iovec { iov_base: data.as_mut_ptr() as *mut libc::c_void, iov_len: data.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    let n = unsafe { libc::recvmsg(std::os::fd::AsRawFd::as_raw_fd(s), &mut msg, flags) };
    if n <= 0 {
        anyhow::bail!("the network helper closed the connection: {}", std::io::Error::last_os_error());
    }
    let mut fd = None;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        if !c.is_null() && (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
            let raw = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const std::os::fd::RawFd);
            // Also set here, where the daemon takes the descriptor: the
            // daemon's children must never inherit the utun.
            fd = Some(owned_fd_cloexec(raw)?);
        }
    }
    let text = String::from_utf8_lossy(&data[..n as usize]);
    Ok((text.trim_end_matches('\n').to_string(), fd))
}

/// Is the helper installed here?
pub fn installed() -> bool {
    std::path::Path::new(PLIST).exists()
}

/// One serialized blocking client for the network helper. All requests run on
/// a single dedicated OS thread (`utun-helper-client`) and reply through a
/// `oneshot` channel, so async event loops never block on helper socket I/O.
#[cfg(unix)]
pub enum HelperOp {
    Open {
        cidr: String,
        mtu: u32,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<Opened>>,
    },
    /// One request; the reply is the helper's text after `ok` (empty for a
    /// bare `ok`).
    Request {
        req: String,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<String>>,
    },
}

#[cfg(unix)]
pub struct HelperClient {
    tx: std::sync::mpsc::Sender<HelperOp>,
}

#[cfg(unix)]
impl HelperClient {
    /// Spawn one dedicated blocking worker thread running `handler` for each
    /// queued operation.
    pub fn spawn_with<F>(mut handler: F) -> Self
    where
        F: FnMut(HelperOp) + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel::<HelperOp>();
        std::thread::Builder::new()
            .name("utun-helper-client".into())
            .spawn(move || {
                while let Ok(op) = rx.recv() {
                    handler(op);
                }
            })
            .expect("spawn utun-helper-client worker");
        Self { tx }
    }

    pub async fn request(&self, req: impl Into<String>) -> anyhow::Result<()> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(HelperOp::Request {
                req: req.into(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker exited"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker dropped reply"))?
            .map(|_| ())
    }

    pub async fn open(&self, cidr: &str, mtu: u32) -> anyhow::Result<Opened> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(HelperOp::Open {
                cidr: cidr.to_string(),
                mtu,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker exited"))?;
        rx.await
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker dropped reply"))?
    }

    /// Blocking: from a thread outside the runtime or a blocking-pool thread.
    /// A runtime worker is refused (`refuse_on_runtime_worker`) before the
    /// request is sent.
    pub fn request_blocking(&self, req: impl Into<String>) -> anyhow::Result<()> {
        self.query_blocking(req).map(|_| ())
    }

    /// Blocking, as [`Self::request_blocking`], answering the reply's text.
    pub fn query_blocking(&self, req: impl Into<String>) -> anyhow::Result<String> {
        refuse_on_runtime_worker("HelperClient::request_blocking", "request().await");
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(HelperOp::Request {
                req: req.into(),
                reply,
            })
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker exited"))?;
        rx.blocking_recv()
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker dropped reply"))?
    }

    /// Blocking, as [`Self::request_blocking`].
    pub fn open_blocking(&self, cidr: &str, mtu: u32) -> anyhow::Result<Opened> {
        refuse_on_runtime_worker("HelperClient::open_blocking", "open().await");
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.tx
            .send(HelperOp::Open {
                cidr: cidr.to_string(),
                mtu,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker exited"))?;
        rx.blocking_recv()
            .map_err(|_| anyhow::anyhow!("utun-helper-client worker dropped reply"))?
    }
}

/// Refuse a blocking helper call on a thread where blocking is not allowed (a
/// runtime worker, or a `block_on` thread), and permit it everywhere else: a
/// plain thread, or the blocking pool, which is where waiting belongs. A
/// reachable handle (`Handle::try_current`) cannot tell those apart (the
/// blocking pool has one too), so the question goes to tokio's own blocking
/// check, on a receiver that is already answered, before anything is sent.
fn refuse_on_runtime_worker(what: &str, instead: &str) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let _ = tx.send(());
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || rx.blocking_recv())).is_err() {
        panic!("{what} must not be called from a Tokio runtime; use {instead}");
    }
}

#[cfg(target_os = "macos")]
pub use shell::{apply_dns, client, client_open, client_open_async, client_query, client_request, client_request_async, first_answer, serve, watch_serving};

#[cfg(target_os = "macos")]
mod shell {
    use super::*;
    use anyhow::{anyhow, bail, Context, Result};
    use std::io::Write;
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Mutex, OnceLock};

    // ---- the helper (root) ----------------------------------------------

    /// Listen on [`SOCKET`] and serve `owner` until killed. Run by launchd.
    /// `allow`: public prefixes the installer permitted (from the plist).
    pub fn serve(owner: u32, allow: Vec<Prefix>, allow_exit: bool) -> Result<()> {
        if unsafe { libc::geteuid() } != 0 {
            bail!("the network helper must run as root");
        }
        if owner == 0 {
            bail!("the network helper serves a user, not root");
        }
        // A key left by a helper that did not get to clean up (a crash).
        let _ = scutil(&dns_script(None));
        // And the exit pins such a helper recorded, unless a utun still carries
        // split exit routes (only this helper restarted, the daemon's utun
        // lives on): then its pins are still needed, and go at the next open.
        match routing_table() {
            Ok(t) if !split_routes_present(&t) => clear_recorded_pins_blocking(),
            Ok(_) => eprintln!("a utun still carries exit routes: the recorded exit pins stay until the next open"),
            Err(e) => eprintln!("recorded exit pins kept, routing table unreadable: {e:#}"),
        }
        // `launchctl bootout` (uninstall) sends SIGTERM: remove both keys
        // then, from a thread of its own (no work in a signal handler).
        // SIGTERM is blocked here, before any other thread exists, so every
        // thread inherits the block and only `sigwait` takes it.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            std::thread::spawn(move || {
                let mut sig = 0;
                libc::sigwait(&set, &mut sig);
                let _ = scutil(&dns_script(None));
                let leases = ownership().retire_all();
                for lease in &leases {
                    if let Err(e) = cleanup_lease(&mut SystemLeaseHost, lease, None) {
                        eprintln!("could not remove {} on helper exit: {e}", lease.name);
                    }
                }
                forget_pin_record_blocking();
                std::process::exit(0);
            });
        }
        let listener = launchd_listener()?;
        let note = std::ffi::CString::new(SERVING_NOTE).expect("no NUL");
        if unsafe { notify_post(note.as_ptr()) } != 0 {
            eprintln!("could not post {SERVING_NOTE}");
        }
        eprintln!("network helper: serving uid {owner} on {SOCKET}, allowlist {allow:?}, exit nodes {}", if allow_exit { "allowed" } else { "not allowed" });
        let allow: &'static [Prefix] = Box::leak(allow.into_boxed_slice());
        for conn in listener.incoming() {
            match conn {
                Ok(s) => {
                    std::thread::spawn(move || session(s, owner, allow, allow_exit));
                }
                Err(e) => eprintln!("accept: {e}"),
            }
        }
        Ok(())
    }

    unsafe extern "C" {
        fn notify_post(name: *const libc::c_char) -> u32;
        fn notify_register_file_descriptor(
            name: *const libc::c_char,
            notify_fd: *mut libc::c_int,
            flags: libc::c_int,
            out_token: *mut libc::c_int,
        ) -> u32;
        fn launch_activate_socket(name: *const libc::c_char, fds: *mut *mut libc::c_int, cnt: *mut libc::size_t) -> libc::c_int;
    }

    /// The socket launchd holds for this job ([`launchd_sockets`]): created,
    /// owned by the allowed uid and listening from the moment the job is
    /// loaded, across every restart of the helper.
    fn launchd_listener() -> Result<UnixListener> {
        use std::os::fd::FromRawFd;
        let name = std::ffi::CString::new(LISTENER).expect("no NUL");
        let (mut fds, mut cnt): (*mut libc::c_int, libc::size_t) = (std::ptr::null_mut(), 0);
        let rc = unsafe { launch_activate_socket(name.as_ptr(), &mut fds, &mut cnt) };
        if rc != 0 {
            bail!("launchd holds no {LISTENER} socket for this job: {}", std::io::Error::from_raw_os_error(rc));
        }
        let all = unsafe { std::slice::from_raw_parts(fds, cnt) }.to_vec();
        unsafe { libc::free(fds.cast()) };
        let [fd] = all[..] else { bail!("launchd holds {} {LISTENER} sockets for this job, not one", all.len()) };
        Ok(unsafe { UnixListener::from_raw_fd(fd) })
    }

    fn peer_uid(s: &UnixStream) -> Option<u32> {
        let (mut uid, mut gid) = (0, 0);
        (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
    }

    /// One connection to the helper. The utun it created lives in `OWNERSHIP`
    /// (the helper's one record of who owns what); this holds only its copy
    /// of the descriptor until the connection ends.
    struct Session {
        conn: u64,
        fd: Option<OwnedFd>,
        allow: &'static [Prefix],
        allow_exit: bool,
    }

    impl Drop for Session {
        /// The connection ended (EOF, daemon stop, crash): its utun and DNS
        /// keys go with it, even on an unwind.
        fn drop(&mut self) {
            let (lease, live) = {
                let mut o = ownership();
                let lease = o.retire(self.conn);
                let live = o.live().cloned();
                (lease, live)
            };
            if let Some(ref lease) = lease {
                if let Err(e) = scutil(&dns_script(None)) {
                    eprintln!("could not remove {DNS_KEY} / {DNS_KEY_BARE}: {e:#}");
                }
                match cleanup_lease(&mut SystemLeaseHost, lease, live.as_ref()) {
                    Ok(()) => ownership().retired_done(&lease.name),
                    Err(e) => eprintln!("could not remove {} after its connection ended: {e}", lease.name),
                }
                if !lease.pins.is_empty() {
                    record_pins_blocking();
                }
            }
            // Dropping the helper's copy closes the descriptor; the interface
            // is already gone when removal succeeded.
            drop(self.fd.take());
        }
    }

    static SLOT: Slot = Slot::new();
    static OWNERSHIP: Mutex<Ownership> = Mutex::new(Ownership::new());
    /// How long a connection may sit idle before `open`. After `open` the
    /// session is the daemon's and idles for as long as the overlay is up.
    const OPEN_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

    fn ownership() -> std::sync::MutexGuard<'static, Ownership> {
        OWNERSHIP.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The retired lease cleanup against the live macOS network state.
    struct SystemLeaseHost;

    impl LeaseHost for SystemLeaseHost {
        fn interface_addrs(&mut self, dev: &str) -> Result<Option<Vec<IpAddr>>, String> {
            super::super::macos::interface_addrs(dev)
        }

        fn routes(&mut self) -> Result<Vec<(Prefix, String)>, String> {
            routing_table().map_err(|e| format!("{e:#}"))
        }

        fn remove_addr(&mut self, dev: &str, addr: IpAddr) -> Result<(), String> {
            super::super::macos::remove_addr(addr, dev).map_err(|e| format!("{e:#}"))
        }

        fn remove_route(&mut self, dev: &str, net: Prefix) -> Result<(), String> {
            super::super::macos::route(false, &net.to_string(), dev).map_err(|e| format!("{e:#}"))
        }

        fn destroy(&mut self, dev: &str) -> Result<(), String> {
            super::super::macos::destroy_utun(dev).map_err(|e| format!("{e:#}"))
        }

        fn remove_pin(&mut self, pin: &Pin) -> Result<(), String> {
            route_pin(false, pin).map(|_| ()).map_err(|e| format!("{e:#}"))
        }
    }

    /// Add or delete one exit pin. `Ok(false)`: the add found the route
    /// already there (someone else's, so not ours to own or remove), or the
    /// delete found it gone.
    fn route_pin(add: bool, pin: &Pin) -> Result<bool> {
        let args = pin_route_args(add, pin);
        let out = crate::l3::command("/sbin/route").args(&args).output().context("exec route")?;
        if out.status.success() {
            return Ok(true);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        let benign = if add { err.contains("File exists") } else { err.contains("not in table") || err.contains("No such process") };
        if benign {
            return Ok(false);
        }
        bail!("route {}: {}", args.join(" "), err.trim())
    }

    /// The system default route's gateway for one family, read now.
    fn default_gateway(v6: bool) -> Result<Option<Gateway>> {
        let mut c = crate::l3::command("/sbin/route");
        c.args(["-n", "get"]);
        if v6 {
            c.arg("-inet6");
        }
        let out = c.arg("default").output().context("exec route get")?;
        // No default route: `route get` fails ("not in table").
        if !out.status.success() {
            return Ok(None);
        }
        Ok(parse_route_get(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Remove [`EXIT_PINS`]: every pin it named is gone.
    fn forget_pin_record_blocking() {
        let _ = std::fs::remove_file(EXIT_PINS);
    }

    /// Write every pin the helper owns to [`EXIT_PINS`] (none: remove it).
    fn record_pins_blocking() {
        let pins = ownership().all_pins();
        let r = if pins.is_empty() {
            std::fs::remove_file(EXIT_PINS).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
        } else {
            std::fs::write(EXIT_PINS, pins_record(&pins))
        };
        if let Err(e) = r {
            eprintln!("could not record the exit pins in {EXIT_PINS}: {e}");
        }
    }

    /// Remove the pins a helper that did not get to clean up recorded.
    fn clear_recorded_pins_blocking() {
        let Ok(text) = std::fs::read_to_string(EXIT_PINS) else { return };
        for pin in parse_pins_record(&text) {
            if let Err(e) = route_pin(false, &pin) {
                eprintln!("could not remove the recorded exit pin {}: {e:#}", pin.net);
            }
        }
        let _ = std::fs::remove_file(EXIT_PINS);
    }

    /// Carry out one validated `exit` request for connection `conn` on its
    /// utun `name`.
    /// `Ok(Some)`: the reply's text (`exit status`).
    fn exit_request(conn: u64, name: &str, x: ExitRequest) -> Result<Option<String>, String> {
        let e = |e: anyhow::Error| format!("{e:#}");
        match x {
            ExitRequest::Pin(net) => {
                let gw = default_gateway(net.addr.is_ipv6())
                    .map_err(e)?
                    .ok_or_else(|| format!("no default route to keep {net} on"))?;
                if gw.through(name) {
                    return Err(format!("the default route leaves through {name} itself"));
                }
                let pin = Pin { net, gw };
                let ours = ownership().live_for(conn).is_some_and(|l| l.pins.contains(&pin));
                // Added now, or already ours: owned. Already there and not
                // ours: someone else's route keeps it local; leave it be.
                if route_pin(true, &pin).map_err(e)? || ours {
                    ownership().add_pin(conn, pin)?;
                    record_pins_blocking();
                } else {
                    ownership().cover(conn, net, true)?;
                }
                Ok(None)
            }
            ExitRequest::Unpin(net) => {
                ownership().cover(conn, net, false)?;
                let taken = ownership().take_pin(conn, net)?;
                if let Some(pin) = taken {
                    record_pins_blocking();
                    route_pin(false, &pin).map_err(e)?;
                }
                Ok(None)
            }
            ExitRequest::On { v4, v6 } => {
                for half in crate::l3::exit_route::split_halves(v4, v6) {
                    let net: Prefix = half.parse()?;
                    super::super::macos::route(true, &half, name).map_err(e)?;
                    if !routes_here(net, name) {
                        return Err(format!("{half} is not routed to {name} after `route add` (another VPN holds it, or {name} has no address of that family)"));
                    }
                    ownership().add_route(conn, net)?;
                }
                Ok(None)
            }
            ExitRequest::Off => {
                // The split routes first: nothing is captured while the pins go.
                let mut failed = Vec::new();
                for half in crate::l3::exit_route::split_halves(true, true) {
                    let net: Prefix = half.parse()?;
                    if ownership().live_for(conn).is_some_and(|l| l.routes.contains(&net)) {
                        match super::super::macos::route(false, &half, name) {
                            Ok(()) => ownership().del_route(conn, net)?,
                            Err(err) => failed.push(format!("{half}: {err:#}")),
                        }
                    }
                }
                let pins = ownership().live_for(conn).map(|l| l.pins.clone()).unwrap_or_default();
                for pin in pins {
                    match route_pin(false, &pin) {
                        Ok(_) => {
                            ownership().take_pin(conn, pin.net)?;
                        }
                        Err(err) => failed.push(format!("{}: {err:#}", pin.net)),
                    }
                }
                if let Some(l) = ownership().live_for(conn).cloned() {
                    for c in l.covered {
                        ownership().cover(conn, c, false)?;
                    }
                }
                record_pins_blocking();
                if failed.is_empty() { Ok(None) } else { Err(failed.join("; ")) }
            }
            ExitRequest::Check => {
                let pins = ownership().live_for(conn).map(|l| l.pins.clone()).unwrap_or_default();
                if pins.is_empty() {
                    return Ok(None);
                }
                // A new network (or a wake on another one): the pins move to
                // its gateway.
                let (gw4, gw6) = (default_gateway(false).map_err(e)?, default_gateway(true).map_err(e)?);
                let moves = repins(&pins, gw4.as_ref(), gw6.as_ref());
                for (old, new) in &moves {
                    if new.gw.through(name) {
                        continue;
                    }
                    let _ = route_pin(false, old);
                    ownership().take_pin(conn, old.net)?;
                    if route_pin(true, new).map_err(e)? {
                        ownership().add_pin(conn, new.clone())?;
                    }
                }
                if !moves.is_empty() {
                    record_pins_blocking();
                }
                // A pin the system dropped (its interface went down and came
                // back on the same gateway) goes back.
                let table = routing_table().map_err(e)?;
                let pins = ownership().live_for(conn).map(|l| l.pins.clone()).unwrap_or_default();
                for pin in pins.iter().filter(|p| !table.iter().any(|(r, dev)| *r == p.net && dev != name)) {
                    route_pin(true, pin).map_err(e)?;
                }
                Ok(None)
            }
            ExitRequest::Status => {
                let table = routing_table().map_err(e)?;
                let lease = ownership().live_for(conn).cloned().ok_or("open first")?;
                Ok(Some(exit_status_line(&exit_status_of(&lease, &table))))
            }
        }
    }

    /// Remove utuns whose owner connection ended; a new open waits for the
    /// old one's addresses and routes to be released first.
    fn remove_retired() -> Result<(), String> {
        let (retired, live) = {
            let o = ownership();
            (o.retired(), o.live().cloned())
        };
        for lease in retired {
            cleanup_lease(&mut SystemLeaseHost, &lease, live.as_ref())
                .map_err(|e| format!("the previous utun {} holding its addresses could not be removed: {e}", lease.name))?;
            ownership().retired_done(&lease.name);
        }
        Ok(())
    }

    fn session(mut s: UnixStream, owner: u32, allow: &'static [Prefix], allow_exit: bool) {
        let uid = peer_uid(&s);
        if !peer_allowed(uid, owner) {
            eprintln!("refused a connection from uid {uid:?}");
            let _ = s.write_all(b"err not permitted\n");
            return;
        }
        let Some(_slot) = SLOT.take(std::time::Duration::from_secs(2)) else {
            eprintln!("refused a second session");
            let _ = s.write_all(b"err busy: another session holds the helper\n");
            return;
        };
        let _ = s.set_read_timeout(Some(OPEN_WITHIN));
        let mut st = Session { conn: ownership().connect(), fd: None, allow, allow_exit };
        while let Some(line) = read_line(&mut s) {
            let reply = match line.clone().and_then(|l| handle(&mut st, &l)) {
                Ok(Reply::Fd(fd, name)) => {
                    let _ = s.set_read_timeout(None);
                    send_with_fd(&s, format!("ok {name}\n").as_bytes(), fd)
                }
                Ok(Reply::Ok) => s.write_all(b"ok\n"),
                Ok(Reply::Text(t)) => s.write_all(format!("ok {}\n", one_line(&t)).as_bytes()),
                Err(e) => {
                    eprintln!("refused {line:?}: {e}");
                    // One reply per request, whatever the error says.
                    s.write_all(format!("err {}\n", one_line(&e)).as_bytes())
                }
            };
            if reply.is_err() {
                break;
            }
        }
        // The connection ended: dropping `st` retires its lease and tears down
        // the utun, its routes and the mesh domains, whatever the connection
        // set (a `dns set` that half-failed may have written one key;
        // removing an absent key is not an error).
    }

    /// A root daemon (no helper) registers the mesh name itself.
    pub fn apply_dns(domains: Option<DnsDomains>) -> Result<()> {
        scutil(&dns_script(domains))
    }

    /// Run one `scutil` script (stdin). Absolute path, fixed arguments.
    fn scutil(script: &str) -> Result<()> {
        use std::process::Stdio;
        let mut child = crate::l3::command("/usr/sbin/scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("exec scutil")?;
        // Wait on every path, so a failed write leaves no zombie.
        let wrote = child.stdin.take().expect("piped").write_all(script.as_bytes());
        let out = child.wait_with_output()?;
        wrote?;
        // scutil reports a failed command on stdout and still exits 0.
        // Removing a key that is already gone is not a failure.
        let said = scutil_complaints(&String::from_utf8_lossy(&out.stdout));
        if !out.status.success() || !said.is_empty() {
            bail!("scutil: {} {}", said.join("; "), String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    /// The domains the system resolvers handle now.
    fn resolver_domains() -> Result<Vec<String>> {
        let out = crate::l3::command("/usr/sbin/scutil").arg("--dns").output().context("exec scutil --dns")?;
        if !out.status.success() {
            bail!("scutil --dns failed");
        }
        Ok(parse_resolver_domains(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Validate and carry out one request. `Ok(Some)` is a fresh utun whose
    /// descriptor goes back with the reply.
    /// What a handled request answers.
    enum Reply {
        /// A fresh utun: its descriptor rides the reply.
        Fd(RawFd, String),
        Ok,
        /// `ok <text>` (`exit status`).
        Text(String),
    }

    fn handle(st: &mut Session, line: &str) -> Result<Reply, String> {
        let req = parse(line)?;
        if matches!(req, Request::Open { .. }) {
            // A utun whose connection ended is removed before a new one is
            // considered: its addresses are not "another interface".
            remove_retired()?;
            // With none live, every recorded pin is stale (a helper and daemon
            // that both died): left, it would send signaling or a relay to an
            // old gateway after a network change.
            if ownership().live().is_none() {
                clear_recorded_pins_blocking();
            }
        }
        let (addrs, subnets) = crate::l3::gate::interface_addrs();
        let routes = match req {
            Request::Route { .. } => routing_table().map_err(|e| format!("{e:#}"))?,
            _ => Vec::new(),
        };
        // Our own registration (any resolver at the responder) is not
        // "another resolver": `parse_resolver_domains` leaves it out.
        let unknown = crate::l3::dns::Upstream::Unknown;
        let (resolver_domains, upstream) = match req {
            Request::Dns(Some(d)) => {
                let labels = d.labels();
                let fresh: Vec<_> = labels.iter().map(|l| (l.as_str(), crate::l3::public_domain_check(l.as_str()))).collect();
                let record = crate::l3::tun::label_record::DIR;
                let settled = crate::l3::tun::label_record::settle(std::path::Path::new(record), 0, &fresh, crate::access_store::now_utc_secs())
                    .map_err(|e| format!("the settled-label record in {record}: {e}"))?;
                let mut up = [unknown; 2];
                for (slot, verdict) in up.iter_mut().zip(settled) {
                    *slot = verdict;
                }
                (resolver_domains().map_err(|e| format!("{e:#}"))?, up)
            }
            _ => (Vec::new(), [unknown; 2]),
        };
        let (own, own_if, own_pins, opened) = {
            let o = ownership();
            let lease = o.live();
            (
                lease.map(|l| l.addrs.clone()).unwrap_or_default(),
                lease.map(|l| l.name.clone()),
                lease.map(|l| l.pins.iter().map(|p| p.net).collect::<Vec<_>>()).unwrap_or_default(),
                o.live_for(st.conn).is_some(),
            )
        };
        let host = Host {
            addrs: &addrs,
            subnets: &subnets,
            routes: &routes,
            own: &own,
            own_pins: &own_pins,
            own_if: own_if.as_deref(),
            allow: st.allow,
            allow_exit: st.allow_exit,
            resolver_domains: &resolver_domains,
            upstream,
        };
        validate(&req, opened, &host)?;
        let e = |e: anyhow::Error| format!("{e:#}");
        match req {
            Request::Open { addr, mtu } => {
                let (fd, name) = super::super::macos::create_utun().map_err(e)?;
                super::super::macos::configure(&name, &format!("{addr}/128"), mtu).map_err(e)?;
                let raw = fd.as_raw_fd();
                ownership().open(st.conn, &name, IpAddr::V6(addr))?;
                st.fd = Some(fd);
                Ok(Reply::Fd(raw, name))
            }
            Request::Addr(a) => {
                let name = ownership().live_for(st.conn).expect("validated").name.clone();
                super::super::macos::alias(&format!("{a}/32"), &name).map_err(e)?;
                ownership().add_addr(st.conn, IpAddr::V4(a))?;
                Ok(Reply::Ok)
            }
            Request::Route { add, net } => {
                let name = {
                    let o = ownership();
                    let lease = o.live_for(st.conn).expect("validated");
                    if !add && !lease.routes.contains(&net) {
                        return Err(format!("{net} was not added by this connection"));
                    }
                    lease.name.clone()
                };
                super::super::macos::route(add, &net.to_string(), &name).map_err(e)?;
                // `route add` reports success for a route that already exists
                // ("File exists"). Own it only if the kernel now sends it here.
                if add && !routes_here(net, &name) {
                    return Err(format!("{net} is not routed to {name} after `route add` (another route holds it, or {name} has no address of that family)"));
                }
                if add {
                    ownership().add_route(st.conn, net)?;
                } else {
                    ownership().del_route(st.conn, net)?;
                }
                Ok(Reply::Ok)
            }
            Request::Dns(domains) => {
                scutil(&dns_script(domains)).map_err(e)?;
                Ok(Reply::Ok)
            }
            Request::Exit(x) => {
                let name = ownership().live_for(st.conn).expect("validated").name.clone();
                return Ok(exit_request(st.conn, &name, x)?.map_or(Reply::Ok, Reply::Text));
            }
        }
    }

    /// The live routing table, both families.
    fn routing_table() -> Result<Vec<(Prefix, String)>> {
        let out = crate::l3::command("/usr/sbin/netstat").arg("-rnW").output().context("exec netstat")?;
        if !out.status.success() {
            bail!("netstat -rnW: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        parse_routes(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| anyhow!("routing table unreadable, so the request is refused: {e}"))
    }

    /// Does the routing table now hold exactly `net` on `dev`?
    fn routes_here(net: Prefix, dev: &str) -> bool {
        routing_table().is_ok_and(|t| t.iter().any(|(r, d)| *r == net && d == dev))
    }

    // ---- the daemon (user) ----------------------------------------------

    /// The helper's first line to a connection made now, read within `left`:
    /// how an install knows the helper it loaded answers. The helper's socket
    /// is dialed only in this file (a session's, `open_on_worker`, and this).
    pub fn first_answer(left: std::time::Duration) -> std::result::Result<String, String> {
        use std::io::BufRead;
        let s = UnixStream::connect(SOCKET).map_err(|e| format!("connect: {e}"))?;
        // macOS refuses SO_RCVTIMEO on a socket its peer already closed
        // (EINVAL): the helper refusing root writes `err not permitted` and
        // closes at once, so its reply is already buffered and a read of a
        // closed socket cannot block. Any other failure is one.
        if let Err(e) = s.set_read_timeout(Some(left)) {
            if e.raw_os_error() != Some(libc::EINVAL) {
                return Err(format!("read timeout: {e}"));
            }
        }
        let mut line = String::new();
        match std::io::BufReader::new(s).read_line(&mut line) {
            Ok(0) => Err("the connection closed without a reply".into()),
            Ok(_) => Ok(line.trim_end().to_string()),
            Err(e) => Err(format!("no reply: {e}")),
        }
    }

    /// Call `serving` each time the helper says it serves
    /// ([`SERVING_NOTE`]), until it returns false. Blocks reading the
    /// notification's descriptor on one thread of its own: no polling.
    pub fn watch_serving(mut serving: impl FnMut() -> bool + Send + 'static) -> Result<()> {
        use std::io::Read;
        use std::os::fd::FromRawFd;
        let note = std::ffi::CString::new(SERVING_NOTE).expect("no NUL");
        let (mut fd, mut token) = (-1, 0);
        let status = unsafe { notify_register_file_descriptor(note.as_ptr(), &mut fd, 0, &mut token) };
        if status != 0 {
            bail!("register for {SERVING_NOTE}: notify status {status}");
        }
        // Each post writes the 4-byte token to the descriptor.
        let mut posts = unsafe { std::fs::File::from_raw_fd(fd) };
        std::thread::Builder::new().name("utun-helper-watch".into()).spawn(move || {
            let mut token = [0u8; 4];
            while posts.read_exact(&mut token).is_ok() {
                if !serving() {
                    return;
                }
            }
            eprintln!("the overlay stopped waiting for the network helper");
        })?;
        Ok(())
    }

    /// The ONE helper client for this process: its worker thread owns the
    /// [`super::HelperSession`] and serves all `open` / `addr` / `route` /
    /// `dns` requests sequentially, returning via `oneshot`.
    pub fn client() -> &'static super::HelperClient {
        static CLIENT: std::sync::OnceLock<super::HelperClient> = std::sync::OnceLock::new();
        CLIENT.get_or_init(|| {
            let mut session: Option<super::HelperSession> = None;
            super::HelperClient::spawn_with(move |op| match op {
                super::HelperOp::Open { cidr, mtu, reply } => {
                    let _ = reply.send(open_on_worker(&mut session, &cidr, mtu));
                }
                super::HelperOp::Request { req, reply } => {
                    let _ = reply.send(request_on_worker(&mut session, &req));
                }
            })
        })
    }

    fn open_on_worker(session: &mut Option<super::HelperSession>, cidr: &str, mtu: u32) -> Result<super::Opened> {
        // The helper serves one session: end ours before asking for another.
        drop(session.take());
        let s = match UnixStream::connect(SOCKET) {
            Ok(s) => s,
            Err(_) if !installed() => bail!(
                "macOS needs the tunlion network helper for a kernel overlay when the daemon is \
                 not root, and it is not installed. Add it with: tunlion up --install"
            ),
            Err(e) => bail!("the tunlion network helper is installed but did not answer at {SOCKET}: {e}"),
        };
        let (opened, kept) = super::HelperSession::open(s, cidr, mtu)?;
        *session = Some(kept);
        Ok(opened)
    }

    fn request_on_worker(session: &mut Option<super::HelperSession>, req: &str) -> Result<String> {
        session
            .as_mut()
            .ok_or_else(|| anyhow!("no network helper session (not root, no helper utun)"))?
            .request(req)
    }

    /// Ask the helper for a utun carrying `cidr` (`<overlay v6>/128`).
    pub fn client_open(cidr: &str, mtu: u32) -> Result<super::Opened> {
        client().open_blocking(cidr, mtu)
    }

    /// Async counterpart of [`client_open`] for callers inside a Tokio runtime.
    pub async fn client_open_async(cidr: &str, mtu: u32) -> Result<super::Opened> {
        client().open(cidr, mtu).await
    }

    /// Send one `addr`/`route` request over the open session.
    pub fn client_request(req: &str) -> Result<()> {
        client().request_blocking(req)
    }

    /// One request over the open session, answering the reply's text.
    pub fn client_query(req: &str) -> Result<String> {
        client().query_blocking(req)
    }

    /// Async counterpart of [`client_request`] for callers inside a Tokio runtime.
    pub async fn client_request_async(req: &str) -> Result<()> {
        client().request(req).await
    }

}

#[cfg(test)]
mod tests {
    /// A blocking request from a blocking-pool thread is legal and answered:
    /// that thread has a runtime handle but is not one of its workers. (A
    /// macOS names rebuild made this call there and the client asserted no
    /// handle, panicking every kernel-mode daemon.)
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_blocking_request_is_answered_on_the_blocking_pool() {
        let client = HelperClient::spawn_with(|op| {
            if let HelperOp::Request { reply, .. } = op {
                let _ = reply.send(Ok(String::new()));
            }
        });
        let got = tokio::task::spawn_blocking(move || client.request_blocking("dns clear")).await;
        assert!(matches!(got, Ok(Ok(()))), "{:?}", got.map(|r| r.map_err(|e| e.to_string())));
    }

    /// `open_blocking` is permitted on the blocking pool (a handle is
    /// reachable there, but it is not a runtime worker) and answered.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_blocking_open_is_answered_on_the_blocking_pool() {
        let client = HelperClient::spawn_with(|op| {
            if let HelperOp::Open { reply, .. } = op {
                let (sock, _peer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
                let _ = reply.send(Ok(Opened::unended(sock.into(), "utun99")));
            }
        });
        let got = tokio::task::spawn_blocking(move || client.open_blocking("fd00::1/128", 1280).map(|o| o.name)).await;
        assert!(matches!(&got, Ok(Ok(n)) if n == "utun99"), "{:?}", got.map(|r| r.map_err(|e| e.to_string())));
    }

    /// On a runtime worker the blocking request is refused with its own
    /// message, before it reaches the worker.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    #[should_panic(expected = "HelperClient::request_blocking must not be called from a Tokio runtime")]
    async fn a_blocking_request_on_a_runtime_worker_is_refused() {
        let client = HelperClient::spawn_with(|op| {
            if let HelperOp::Request { .. } = op {
                panic!("the request reached the worker");
            }
        });
        let _ = client.request_blocking("dns clear");
    }

    /// A fake helper on the other end of `ours`: answers `open` with a
    /// descriptor and `utun9`, then each request with `ok`, until it is told
    /// to end the session.
    #[cfg(unix)]
    fn fake_helper(theirs: std::os::unix::net::UnixStream, end: std::sync::mpsc::Receiver<()>) -> std::thread::JoinHandle<Vec<String>> {
        use std::io::Write;
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut s = theirs;
            let open = read_line(&mut s).expect("open line").expect("utf-8");
            let (utun, _keep) = std::os::unix::net::UnixStream::pair().expect("socketpair");
            send_with_fd(&s, b"ok utun9\n", std::os::fd::AsRawFd::as_raw_fd(&utun)).expect("send fd");
            seen.push(open);
            let req = read_line(&mut s).expect("request line").expect("utf-8");
            s.write_all(b"ok\n").expect("reply");
            seen.push(req);
            let _ = end.recv();
            seen
        })
    }

    /// The helper ending the session (restarted by launchd, replaced by an
    /// install, crashed) is seen by the utun it owned at once, with no
    /// request to discover it: that utun's addresses, routes and names went
    /// with the session, so the endpoint is gone and overlay health reopens it.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_end_of_a_helper_session_is_seen_without_a_request() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let (end_helper, end) = std::sync::mpsc::channel();
        let helper = fake_helper(theirs, end);
        let (opened, mut session) = tokio::task::spawn_blocking(move || HelperSession::open(ours, "fdf1::1/128", 1280))
            .await
            .expect("open task")
            .expect("open");
        assert_eq!(opened.name, "utun9");
        let (reply, session) = tokio::task::spawn_blocking(move || (session.request("dns clear").map_err(|e| e.to_string()), session))
            .await
            .expect("request task");
        assert_eq!(reply, Ok(String::new()));
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, opened.session_end.ended()).await.is_err(),
            "a live session reads as ended"
        );
        end_helper.send(()).expect("end the helper");
        assert_eq!(helper.join().expect("helper"), ["open fdf1::1/128 1280", "dns clear"]);
        tokio::time::timeout(std::time::Duration::from_secs(10), opened.session_end.ended())
            .await
            .expect("the helper ended the session and the utun it owned never saw it");
        drop(session);
    }

    /// The race: a daemon reopening right after launchd restarted or loaded
    /// the helper connected before the helper was listening, and the reopen
    /// failed. launchd owns the socket instead: it exists, listening, for as
    /// long as the job is loaded, so a connection made while the helper
    /// starts waits for it. Only the installing uid may connect.
    #[test]
    fn launchd_holds_the_helper_socket_for_the_owner_only() {
        let sockets = launchd_sockets(501);
        let listener = format!("<key>{LISTENER}</key>");
        assert!(sockets.contains("<key>Sockets</key>") && sockets.contains(&listener), "{sockets}");
        assert!(sockets.contains(&format!("<key>SockPathName</key><string>{SOCKET}</string>")), "{sockets}");
        assert!(sockets.contains("<key>SockPathOwner</key><integer>501</integer>"), "{sockets}");
        assert!(sockets.contains("<key>SockPathMode</key><integer>384</integer>"), "0600: {sockets}");
    }

    /// Guard: the helper never creates its own socket; it serves the one
    /// launchd holds.
    #[test]
    fn the_helper_serves_the_socket_launchd_holds() {
        let code = tunlion_source_scan::production(&tunlion_source_scan::source!("utun_helper.rs"));
        assert!(!code.contains(concat!("UnixListener::", "bind(")), "the helper binds its own socket");
        assert!(code.contains(concat!("launch_activate_", "socket(")), "the helper does not take launchd's socket");
    }

    /// The race on a fresh load: launchd binds the socket file before it
    /// sets its owner and mode and listens on it, so the file appearing is
    /// not the helper serving, and a daemon woken by it could be refused
    /// with nothing to wake it again. The helper itself says it serves, once
    /// it holds launchd's listening socket, and the daemon wakes on that.
    #[test]
    fn the_daemon_wakes_on_the_helper_saying_it_serves() {
        let code = tunlion_source_scan::production(&tunlion_source_scan::source!("utun_helper.rs"));
        let serve = &code[code.find("pub fn serve(").expect("serve")..];
        let listener = serve.find("launchd_listener()?").expect("serve takes launchd's socket");
        let said = serve.find("notify_post(").expect("the helper never says it serves");
        assert!(listener < said, "the helper says it serves before it holds the listening socket");
        let watch = &code[code.find("pub fn watch_serving(").expect("watch_serving")..];
        let watch = &watch[..watch.find("\n    }\n").expect("end of watch_serving")];
        assert!(watch.contains("notify_register_file_descriptor("), "the daemon does not wake on the helper's word");
        assert!(!watch.contains("EVFILT_VNODE"), "the daemon wakes on the socket file appearing");
    }

    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }
    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const ME6: &str = "fdf1:1af7:c30d:1:2:3:4:5";
    const ME4: &str = "198.18.7.9";

    /// `netstat -rn` on a Mac with a LAN, a corporate VPN on utun3 that pushed
    /// 10.20.0.0/16, and this connection's utun4 (its /48 and the host route
    /// macOS adds on lo0 for its own address).
    const NETSTAT: &str = "Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
10.20/16           link#17            UCS                 utun3
10.99/24           link#18            UCS                 utun4
127                127.0.0.1          UCS                   lo0
127.0.0.1          127.0.0.1          UH                    lo0
169.254            link#11            UCS                   en0      !
192.168.1          link#11            UCS                   en0      !
192.168.1.1/32     link#11            UCS                   en0      !
192.168.1.20/32    link#11            UCS                   en0      !

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::%utun0                            UGcIg               utun0
::1                                     ::1                                     UHL                   lo0
fdf1:1af7:c30d::/48                     utun4                                   USc                 utun4
fdf1:1af7:c30d:1:2:3:4:5                link#18                                 UHL                   lo0
fe80::%lo0/64                           fe80::1%lo0                             UcI                   lo0
ff00::/8                                ::1                                     UmCI                  lo0
";

    /// A Mac on a home LAN, with loopback, after this connection opened utun4.
    fn host<'a>(own: &'a [IpAddr], addrs: &'a [IpAddr], subnets: &'a [Prefix]) -> Host<'a> {
        let routes: &'static [(Prefix, String)] = Box::leak(parse_routes(NETSTAT).expect("sample parses").into_boxed_slice());
        Host {
            addrs,
            subnets,
            routes,
            own,
            own_pins: &[],
            own_if: Some("utun4"),
            allow: &[],
            allow_exit: true,
            resolver_domains: &[],
            upstream: [crate::l3::dns::Upstream::Unknown; 2],
        }
    }

    /// `dns set` names one private label, after `open`, and nothing else.
    #[test]
    fn dns_requests_take_one_private_label() {
        use crate::l3::dns::Upstream;
        assert_eq!(parse("dns clear"), Ok(Request::Dns(None)));
        let Ok(Request::Dns(Some(l))) = parse("dns set home-lab") else { panic!("parses") };
        assert_eq!(l.labels().iter().map(|l| l.as_str()).collect::<Vec<_>>(), ["home-lab"]);
        let Ok(Request::Dns(Some(two))) = parse("dns set aerukz4jvp lion") else { panic!("two parse") };
        assert_eq!(two.labels().iter().map(|l| l.as_str()).collect::<Vec<_>>(), ["aerukz4jvp", "lion"]);
        for bad in [
            "dns set", "dns set a.b", "dns set local", "dns set HOME", "dns set home.", "dns off", "dns set -x",
            "dns set home home", "dns set a b c", "dns set lab local", "dns set lab Lion", "dns set lab b.c",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let (addrs, subnets) = lan();
        let own = [a(ME6)];
        let base = host(&own, &addrs, &subnets);
        let req = parse("dns set lab").unwrap();
        let with = |up: Upstream, doms: &'static [String]| Host { upstream: [up, Upstream::Unknown], resolver_domains: doms, ..host(&own, &addrs, &subnets) };
        assert_eq!(validate(&req, false, &with(Upstream::Absent, &[])), Err("open first".into()));
        assert_eq!(validate(&req, true, &with(Upstream::Absent, &[])), Ok(()));
        // Fail closed: a public domain, or an unanswered check, is refused.
        assert!(validate(&req, true, &with(Upstream::Resolves, &[])).unwrap_err().contains("public domain"));
        assert!(validate(&req, true, &base).unwrap_err().contains("could not check"));
        // A domain another resolver (a VPN) handles, or one under it, is theirs.
        let vpn: &'static [String] = Box::leak(vec!["corp.lab".to_string()].into_boxed_slice());
        assert!(validate(&req, true, &with(Upstream::Absent, vpn)).unwrap_err().contains("corp.lab"), "a domain under the label is taken");
        let same: &'static [String] = Box::leak(vec!["lab".to_string()].into_boxed_slice());
        assert!(validate(&req, true, &with(Upstream::Absent, same)).is_err());
        let unrelated: &'static [String] = Box::leak(vec!["local".to_string(), "flab".to_string()].into_boxed_slice());
        assert_eq!(validate(&req, true, &with(Upstream::Absent, unrelated)), Ok(()));
        assert_eq!(validate(&parse("dns clear").unwrap(), true, &base), Ok(()));
        // Two domains: each is checked on its own; one bad one refuses both.
        let two = parse("dns set lab lion").unwrap();
        let both = |a: Upstream, b: Upstream, doms: &'static [String]| Host { upstream: [a, b], resolver_domains: doms, ..host(&own, &addrs, &subnets) };
        assert_eq!(validate(&two, true, &both(Upstream::Absent, Upstream::Absent, &[])), Ok(()));
        assert!(validate(&two, true, &both(Upstream::Absent, Upstream::Resolves, &[])).unwrap_err().contains("lion is a public domain"));
        assert!(validate(&two, true, &both(Upstream::Absent, Upstream::Unknown, &[])).unwrap_err().contains("could not check that lion"));
        let vpn_lion: &'static [String] = Box::leak(vec!["corp.lion".to_string()].into_boxed_slice());
        assert!(validate(&two, true, &both(Upstream::Absent, Upstream::Absent, vpn_lion)).unwrap_err().contains("corp.lion"));
        assert_eq!(validate(&two, false, &both(Upstream::Absent, Upstream::Absent, &[])), Err("open first".into()));
    }

    /// Our own resolvers (at the responder), and their domain on the search
    /// list, never count as the host's: a crash-restart re-registers.
    #[test]
    fn our_own_resolvers_are_not_the_hosts() {
        let scutil = "DNS configuration\n\nresolver #1\n  search domain[0] : corp.example\n  search domain[1] : b.lab\n  nameserver[0] : 192.168.1.1\n\nresolver #2\n  domain   : lab\n  nameserver[0] : fdf1:1af7:c30d::53\n\nresolver #3\n  domain   : b.lab\n  nameserver[0] : fdf1:1af7:c30d::53\n\nresolver #4\n  domain   : vpn.corp\n  nameserver[0] : 10.0.0.1\n";
        let doms = parse_resolver_domains(scutil);
        assert_eq!(doms, vec!["corp.example".to_string(), "vpn.corp".to_string()]);
        assert_eq!(crate::l3::dns::domain_taken("lab", &doms), None, "our stale keys never block our own name");
        assert_eq!(crate::l3::dns::domain_taken("corp", &doms), Some("vpn.corp"), "another resolver's still do");
    }

    /// Fail closed across protocols: a request form this helper does not
    /// know is refused whole, never half-applied (an older helper refuses
    /// `dns set <label> <local name>` the same way this one refuses a third
    /// domain or a new verb).
    #[test]
    fn unknown_request_forms_are_refused() {
        for bad in ["dns set a b c", "dns add lab", "dns set", "names on", "route add", "open"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        // An unknown form is refused with the reason every protocol sends, and
        // only that reason marks a refusal as "this helper is older".
        assert_eq!(parse("names on"), Err(UNKNOWN_REQUEST.to_string()));
        let old = Refused { request: "dns set a b".into(), reason: UNKNOWN_REQUEST.into() };
        assert!(old.unknown_request());
        let content = Refused { request: "dns set a b".into(), reason: "b is a public domain".into() };
        assert!(!content.unknown_request());
    }

    /// Every reply is one line, so a multi-line error never shifts the
    /// replies to later requests; removing an absent key is not an error.
    #[test]
    fn replies_stay_one_line() {
        assert_eq!(one_line("a\nb\r\n\nc"), "a; b; c");
        assert_eq!(scutil_complaints("No such key\nNo such key\n"), Vec::<String>::new());
        assert_eq!(scutil_complaints("No such key\nset: invalid\n"), vec!["set: invalid".to_string()]);
    }

    #[test]
    fn the_dns_script_writes_one_key_and_removes_it() {
        let Ok(Request::Dns(l)) = parse("dns set lab") else { panic!() };
        assert_eq!(
            dns_script(l),
            format!("d.init\nd.add ServerAddresses * fdf1:1af7:c30d::53\nd.add SupplementalMatchDomains * lab\nd.add SupplementalMatchDomainsNoSearch # 1\nset {DNS_KEY}\nd.init\nd.add ServerAddresses * fdf1:1af7:c30d::53\nd.add SupplementalMatchDomains * b.lab\nd.add SearchOrder # 2000000\nset {DNS_KEY_BARE}\nquit\n")
        );
        assert_eq!(dns_script(None), format!("remove {DNS_KEY}\nremove {DNS_KEY_BARE}\nquit\n"));
        // Two domains share the match key; only the label is searched.
        let Ok(Request::Dns(two)) = parse("dns set aerukz4jvp lion") else { panic!() };
        let s = dns_script(two);
        assert!(s.contains("d.add SupplementalMatchDomains * aerukz4jvp lion\n"), "{s}");
        assert!(s.contains("d.add SupplementalMatchDomains * b.aerukz4jvp\n") && !s.contains("b.lion"), "{s}");
        let scutil = "DNS configuration\n\nresolver #1\n  search domain[0] : home\n  nameserver[0] : 1.1.1.1\n\nresolver #2\n  domain   : local\n  options  : mdns\n\nresolver #3\n  domain   : Corp.Example.\n";
        assert_eq!(parse_resolver_domains(scutil), vec!["corp.example".to_string(), "home".to_string(), "local".to_string()]);
        // The host's own search domain `lan` is taken: `dns set lan` is refused.
        let scutil_lan = "resolver #1\n  search domain[0] : lan\n  search domain[1] : Office.Corp.\n  nameserver[0] : 192.168.1.1\n";
        let doms: &'static [String] = Box::leak(parse_resolver_domains(scutil_lan).into_boxed_slice());
        assert_eq!(doms, ["lan".to_string(), "office.corp".to_string()]);
        let (addrs, subnets) = lan();
        let own = [a(ME6)];
        let h = Host { upstream: [crate::l3::dns::Upstream::Absent; 2], resolver_domains: doms, ..host(&own, &addrs, &subnets) };
        assert!(validate(&parse("dns set lan").unwrap(), true, &h).unwrap_err().contains("already resolves lan"));
        assert!(validate(&parse("dns set corp").unwrap(), true, &h).unwrap_err().contains("office.corp"));
        assert_eq!(validate(&parse("dns set meshlab").unwrap(), true, &h), Ok(()));
    }

    fn lan() -> (Vec<IpAddr>, Vec<Prefix>) {
        let mut addrs = vec![a("127.0.0.1"), a("::1"), a("192.168.1.20"), a("fe80::1"), a(ME6)];
        let subnets = vec![p("127.0.0.1/8"), p("192.168.1.20/24")];
        addrs.push(a("100.101.102.103")); // another VPN's utun
        (addrs, subnets)
    }

    fn check(line: &str, opened: bool) -> Result<(), String> {
        let (addrs, subnets) = lan();
        let own = [a(ME6)];
        validate(&parse(line)?, opened, &host(&own, &addrs, &subnets))
    }

    #[test]
    fn parses_exactly_the_three_requests() {
        assert_eq!(parse(&format!("open {ME6}/128 1280")), Ok(Request::Open { addr: ME6.parse().unwrap(), mtu: 1280 }));
        assert_eq!(parse(&format!("addr {ME4}/32")), Ok(Request::Addr(ME4.parse().unwrap())));
        assert_eq!(parse("route add 10.66.0.0/24"), Ok(Request::Route { add: true, net: p("10.66.0.0/24") }));
        assert_eq!(parse("route del fdf1:1af7:c30d::/48"), Ok(Request::Route { add: false, net: p("fdf1:1af7:c30d::/48") }));
        for bad in [
            "",
            "open",
            &format!("open {ME6}/64 1280"),
            &format!("open {ME4}/128 1280"),
            &format!("open {ME6}/128 1280 utun9"),
            &format!("open  {ME6}/128 1280"),
            &format!("addr {ME4}/24"),
            "addr fdf1:1af7:c30d::1/32",
            "route add 10.66.0.1/24",
            "route add 10.66.0.0",
            "route flush 10.66.0.0/24",
            "route add 10.66.0.0/24 -interface en0",
            "ROUTE add 10.66.0.0/24",
            &format!("route add 10.0.0.0/8{}", " ".repeat(200)),
        ] {
            assert!(parse(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn open_takes_only_an_overlay_address_once() {
        let (addrs, subnets) = lan();
        let fresh = host(&[], &addrs[..4], &subnets);
        let open = |l: &str| validate(&parse(l).unwrap(), false, &fresh);
        assert_eq!(open(&format!("open {ME6}/128 1280")), Ok(()));
        assert!(open("open fd00::1/128 1280").is_err(), "outside the overlay prefix");
        assert!(open("open 2001:db8::1/128 1280").is_err());
        assert!(open(&format!("open {ME6}/128 576")).is_err(), "mtu below IPv6 minimum");
        assert!(open(&format!("open {ME6}/128 65535")).is_err());
        // The address already lives on another interface (another user's overlay).
        let taken = host(&[], &addrs, &subnets);
        assert!(validate(&parse(&format!("open {ME6}/128 1280")).unwrap(), false, &taken).is_err());
        assert_eq!(check(&format!("open {ME6}/128 1280"), true), Err("already open".into()));
    }

    #[test]
    fn nothing_runs_before_open() {
        assert_eq!(check(&format!("addr {ME4}/32"), false), Err("open first".into()));
        assert_eq!(check("route add 10.66.0.0/24", false), Err("open first".into()));
    }

    #[test]
    fn addr_takes_only_the_overlay_v4() {
        assert_eq!(check(&format!("addr {ME4}/32"), true), Ok(()));
        assert!(check("addr 192.168.1.77/32", true).is_err());
        assert!(check("addr 10.0.0.1/32", true).is_err());
    }

    #[test]
    fn routes_accept_the_overlay_and_granted_subnets() {
        assert_eq!(check("route add fdf1:1af7:c30d::/48", true), Ok(()), "own address is excluded");
        assert_eq!(check("route add 198.18.0.0/15", true), Ok(()));
        assert_eq!(check("route add 10.66.0.0/24", true), Ok(()));
        assert_eq!(check("route add 10.0.0.0/12", true), Ok(()));
        assert_eq!(check("route add fd00:66::/64", true), Ok(()));
    }

    #[test]
    fn routes_refuse_defaults_and_their_halves() {
        for r in ["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "64.0.0.0/7", "::/0", "::/1", "8000::/1", "2000::/3"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("default route"), "{r}: {e}");
        }
    }

    #[test]
    fn routes_refuse_reserved_ranges() {
        for r in ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/8", "239.1.0.0/16", "fe80::/64", "ff02::/16"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("reserved"), "{r}: {e}");
        }
    }

    #[test]
    fn routes_refuse_what_another_interface_holds() {
        // The LAN itself, a slice of it, and another VPN's address.
        for r in ["192.168.1.0/24", "192.168.1.128/25", "192.168.0.0/16", "100.64.0.0/10"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("another interface"), "{r}: {e}");
        }
        // Another user's overlay utun: an overlay address that is not ours.
        let (mut addrs, subnets) = lan();
        addrs.push(a("fdf1:1af7:c30d:9::9"));
        addrs.push(a("198.18.200.1"));
        let own = [a(ME6), a(ME4)];
        let h = host(&own, &addrs, &subnets);
        for r in ["fdf1:1af7:c30d::/48", "198.18.0.0/15"] {
            let e = validate(&parse(&format!("route add {r}")).unwrap(), true, &h).unwrap_err();
            assert!(e.contains("another interface"), "{r}: {e}");
        }
        let e = validate(&parse("addr 198.18.200.1/32").unwrap(), true, &h).unwrap_err();
        assert!(e.contains("another interface"), "{e}");
    }

    #[test]
    fn netstat_destinations_parse_as_macos_abbreviates_them() {
        let r = parse_routes(NETSTAT).expect("sample parses");
        let has = |d: &str, dev: &str| r.iter().any(|(q, i)| *q == p(d) && i == dev);
        assert!(has("10.20.0.0/16", "utun3"), "{r:?}");
        // What the helper checks after `route add` to own the route.
        assert!(has("10.99.0.0/24", "utun4"));
        assert!(has("192.168.1.0/24", "en0"));
        assert!(has("127.0.0.0/8", "lo0"));
        assert!(has("127.0.0.1/32", "lo0"));
        assert!(has("192.168.1.1/32", "en0"));
        assert!(has("fdf1:1af7:c30d::/48", "utun4"));
        assert!(has("fdf1:1af7:c30d:1:2:3:4:5/128", "lo0"));
        assert!(has("fe80::/64", "lo0"));
        assert!(!r.iter().any(|(q, _)| q.len == 0), "default routes and headers are skipped");
    }

    #[test]
    fn an_unreadable_routing_table_refuses() {
        let with = |from: &str, to: &str| {
            assert!(NETSTAT.contains(from), "{from}");
            NETSTAT.replacen(from, to, 1)
        };
        let cases = [
            ("empty output", String::new()),
            ("hex mask", with("10.20/16           link#17", "10.20&0xffff0000  link#17")),
            ("truncated IPv6", with("fdf1:1af7:c30d:1:2:3:4:5   ", "fdf1:1af7:c30d:1:2:3:")),
            ("no interface", with("10.20/16           link#17            UCS                 utun3", "10.20/16           link#17")),
            ("no IPv6 section", NETSTAT.split("Internet6:").next().unwrap().to_string()),
            ("no loopback", NETSTAT.lines().filter(|l| !l.contains("lo0")).collect::<Vec<_>>().join("\n")),
            ("no header", NETSTAT.lines().filter(|l| !l.starts_with("Destination")).collect::<Vec<_>>().join("\n")),
        ];
        for (what, text) in cases {
            assert!(parse_routes(&text).is_err(), "{what} must refuse:\n{text}");
        }
        assert!(parse_routes(NETSTAT).is_ok());
    }

    #[test]
    fn public_prefixes_need_the_installed_allowlist() {
        for r in ["1.1.1.0/24", "8.8.8.0/24", "17.0.0.0/8", "142.250.0.0/15", "2001:4860::/32", "2a00:1450::/32"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("public address space"), "{r}: {e}");
        }
        let (addrs, subnets) = lan();
        let own = [a(ME6)];
        let allow = [p("1.1.1.0/24")];
        let h = Host { allow: &allow, ..host(&own, &addrs, &subnets) };
        let route = |r: &str| validate(&parse(&format!("route add {r}")).unwrap(), true, &h);
        assert_eq!(route("1.1.1.0/24"), Ok(()));
        assert_eq!(route("1.1.1.128/25"), Ok(()));
        assert!(route("1.1.0.0/16").is_err(), "wider than the allowlisted prefix");
        assert!(route("8.8.8.0/24").is_err());
    }

    #[test]
    fn routes_refuse_an_existing_route_on_another_interface() {
        // Another VPN's 10.20.0.0/16: inside it, equal to it, or around it.
        for r in ["10.20.0.0/24", "10.20.0.0/16", "10.0.0.0/8"] {
            let e = check(&format!("route add {r}"), true).unwrap_err();
            assert!(e.contains("existing route 10.20.0.0/16 via utun3"), "{r}: {e}");
        }
        // Nor can it be deleted through the helper.
        let e = check("route del 10.20.0.0/16", true).unwrap_err();
        assert!(e.contains("utun3"), "{e}");
        // This connection's own routes and its own address's lo0 host route
        // do not count against it.
        assert_eq!(check("route add 10.99.0.0/24", true), Ok(()));
        assert_eq!(check("route del 10.99.0.0/24", true), Ok(()));
        assert_eq!(check("route add fdf1:1af7:c30d::/48", true), Ok(()));
        assert_eq!(check("route add 10.30.0.0/16", true), Ok(()), "free private space");
    }

    #[test]
    fn one_session_at_a_time() {
        use std::time::Duration;
        let slot = Slot::new();
        let first = slot.take(Duration::ZERO).expect("free");
        assert!(slot.take(Duration::from_millis(50)).is_none(), "a second session is refused");
        drop(first);
        let again = slot.take(Duration::ZERO).expect("freed when the first ends");
        // A session that ends while the next one waits (a daemon reopening).
        let slot = std::sync::Arc::new(Slot::new());
        let held = std::sync::Arc::clone(&slot);
        let t = std::thread::spawn(move || {
            let g = held.take(Duration::ZERO).expect("free");
            std::thread::sleep(Duration::from_millis(100));
            drop(g);
        });
        std::thread::sleep(Duration::from_millis(20));
        assert!(slot.take(Duration::from_secs(5)).is_some(), "the waiter gets it once freed");
        t.join().unwrap();
        drop(again);
    }

    #[test]
    fn only_the_installing_uid_may_connect() {
        assert!(peer_allowed(Some(501), 501));
        assert!(!peer_allowed(Some(502), 501));
        assert!(!peer_allowed(Some(0), 501), "root does not need the helper");
        assert!(!peer_allowed(None, 501), "unknown peer");
        assert!(!peer_allowed(Some(0), 0), "never installed for root");
    }

    /// The utun lives exactly as long as the connection that asked for it:
    /// ending the connection hands the lease back for teardown, and the next
    /// connection asking for the same identity addresses gets them.
    #[test]
    fn the_helper_tears_down_a_utun_when_its_connection_ends() {
        let mut own = Ownership::new();
        let c1 = own.connect();
        assert!(own.open(c1, "utun6", a(ME6)).is_ok(), "first connection opens");
        own.add_addr(c1, a(ME4)).unwrap();
        own.add_route(c1, p("fdf1:1af7:c30d::/48")).unwrap();
        let ended = own.retire(c1).expect("ending the connection returns its lease to tear down");
        assert_eq!(ended.name, "utun6");
        assert_eq!(ended.addrs, vec![a(ME6), a(ME4)], "its addresses are removed with it");
        assert_eq!(ended.routes, vec![p("fdf1:1af7:c30d::/48")], "and its routes");
        assert!(own.live().is_none());
        assert_eq!(own.retired(), vec![ended.clone()], "the old utun is torn down first");
        own.retired_done(&ended.name);
        assert!(own.retired().is_empty());
        // The new daemon asks for the same identity addresses while the old
        // owner is gone: it gets them, never a refusal.
        let c2 = own.connect();
        assert_eq!(own.open(c2, "utun7", a(ME6)), Ok(()));
        assert_eq!(own.live().unwrap().conn, c2);
    }

    /// One owner: only the connection holding the lease may change its
    /// addresses or routes, and only that connection ending retires it.
    #[test]
    fn only_the_owning_connection_changes_or_retires_the_lease() {
        let mut own = Ownership::new();
        let c1 = own.connect();
        let c2 = own.connect();
        assert!(own.open(c1, "utun6", a(ME6)).is_ok());
        assert!(own.add_addr(c2, a(ME4)).is_err());
        assert!(own.add_route(c2, p("10.66.0.0/24")).is_err());
        assert!(own.del_route(c2, p("10.66.0.0/24")).is_err());
        assert!(own.retire(c2).is_none(), "another connection cannot retire it");
        assert!(own.live().is_some(), "the owner keeps it");
        assert!(own.open(c2, "utun7", a(ME6)).is_err(), "still owned by c1");
        assert!(own.add_route(c1, p("10.66.0.0/24")).is_ok());
        assert!(own.del_route(c1, p("10.66.0.0/24")).is_ok());
        assert!(own.retire(c1).is_some());
        assert!(own.live().is_none());
    }

    #[derive(Default)]
    struct MockHost {
        ifaces: std::collections::BTreeMap<String, Vec<IpAddr>>,
        routes: Vec<(Prefix, String)>,
        ops: Vec<String>,
        fail_iface_read: Option<String>,
        fail_route_read: Option<String>,
        fail_remove_addr: Option<String>,
        fail_remove_route: Option<String>,
        fail_destroy: Option<String>,
        ignore_remove_addr: bool,
        ignore_remove_route: bool,
    }

    impl LeaseHost for MockHost {
        fn interface_addrs(&mut self, dev: &str) -> Result<Option<Vec<IpAddr>>, String> {
            if let Some(e) = &self.fail_iface_read {
                return Err(e.clone());
            }
            Ok(self.ifaces.get(dev).cloned())
        }

        fn routes(&mut self) -> Result<Vec<(Prefix, String)>, String> {
            if let Some(e) = &self.fail_route_read {
                return Err(e.clone());
            }
            Ok(self.routes.clone())
        }

        fn remove_addr(&mut self, dev: &str, addr: IpAddr) -> Result<(), String> {
            self.ops.push(format!("remove-addr {dev} {addr}"));
            if let Some(e) = &self.fail_remove_addr {
                return Err(e.clone());
            }
            if !self.ignore_remove_addr {
                if let Some(cur) = self.ifaces.get_mut(dev) {
                    cur.retain(|a| *a != addr);
                }
            }
            Ok(())
        }

        fn remove_route(&mut self, dev: &str, net: Prefix) -> Result<(), String> {
            self.ops.push(format!("remove-route {dev} {net}"));
            if let Some(e) = &self.fail_remove_route {
                return Err(e.clone());
            }
            if !self.ignore_remove_route {
                self.routes.retain(|(r, d)| !(r == &net && d == dev));
            }
            Ok(())
        }

        fn remove_pin(&mut self, pin: &Pin) -> Result<(), String> {
            self.ops.push(format!("remove-pin {}", pin.net));
            self.routes.retain(|(r, _)| *r != pin.net);
            Ok(())
        }

        fn destroy(&mut self, dev: &str) -> Result<(), String> {
            self.ops.push(format!("destroy {dev}"));
            if let Some(e) = &self.fail_destroy {
                return Err(e.clone());
            }
            self.ifaces.remove(dev);
            Ok(())
        }
    }

    fn owned_lease(name: &str) -> Lease {
        Lease {
            conn: 1,
            name: name.to_string(),
            addrs: vec![a(ME6), a(ME4)],
            routes: vec![p("fdf1:1af7:c30d::/48"), p("198.18.0.0/15")],
            pins: Vec::new(),
            covered: Vec::new(),
        }
    }

    /// The holder keeps the utun fd open, so `destroy` fails with EINVAL. The
    /// lease still releases its exact v4/v6 addresses and routes first, and
    /// verifies they are gone before the best-effort destroy.
    #[test]
    fn retiring_a_lease_releases_its_addresses_and_routes_while_a_fd_holds_the_utun() {
        let lo6 = a("fe80::1");
        let route6 = p("fdf1:1af7:c30d::/48");
        let route4 = p("198.18.0.0/15");
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![a(ME6), a(ME4), lo6])].into(),
            routes: vec![
                (route6, "utun4".into()),
                (route4, "utun4".into()),
                (p("fe80::/64"), "utun4".into()),
                (p("ff00::/8"), "utun4".into()),
            ],
            fail_destroy: Some("ifconfig utun4 destroy: ifconfig: SIOCIFDESTROY: Invalid argument".into()),
            ..MockHost::default()
        };
        let lease = owned_lease("utun4");
        assert_eq!(cleanup_lease(&mut host, &lease, None), Ok(()));
        assert_eq!(host.ifaces["utun4"], vec![lo6], "only the kernel link-local address stays");
        assert_eq!(
            host.routes,
            vec![(p("fe80::/64"), "utun4".to_string()), (p("ff00::/8"), "utun4".to_string())],
            "only the kernel IPv6 link routes stay"
        );
        assert_eq!(
            host.ops,
            vec![
                format!("remove-addr utun4 {ME6}"),
                format!("remove-addr utun4 {ME4}"),
                format!("remove-route utun4 {route6}"),
                format!("remove-route utun4 {route4}"),
                "destroy utun4".to_string(),
            ],
            "remove exact owned state, then destroy last"
        );
    }

    #[test]
    fn cleanup_destroys_the_old_utun_when_only_kernel_state_remains() {
        let route6 = p("fdf1:1af7:c30d::/48");
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![a(ME6), a(ME4), a("fe80::1")])].into(),
            routes: vec![(route6, "utun4".into()), (p("ff00::/8"), "utun4".into())],
            ..MockHost::default()
        };
        let lease = owned_lease("utun4");
        assert_eq!(cleanup_lease(&mut host, &lease, None), Ok(()));
        assert!(!host.ifaces.contains_key("utun4"), "a safely empty old utun is destroyed");
        assert_eq!(host.ops.last().map(String::as_str), Some("destroy utun4"));
    }

    #[test]
    fn cleanup_leaves_foreign_addresses_and_routes_and_never_destroys_them() {
        let foreign4 = a("192.0.2.10");
        let foreign_route = p("10.20.0.0/16");
        let route6 = p("fdf1:1af7:c30d::/48");
        let lo6 = a("fe80::1");
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![a(ME6), a(ME4), foreign4, lo6])].into(),
            routes: vec![(route6, "utun4".into()), (foreign_route, "utun4".into()), (p("fe80::/64"), "utun4".into())],
            ..MockHost::default()
        };
        let mut lease = owned_lease("utun4");
        lease.routes = vec![route6];
        assert_eq!(cleanup_lease(&mut host, &lease, None), Ok(()));
        assert_eq!(host.ifaces["utun4"], vec![foreign4, lo6], "foreign address stays");
        assert_eq!(
            host.routes,
            vec![(foreign_route, "utun4".to_string()), (p("fe80::/64"), "utun4".to_string())],
            "foreign route stays"
        );
        assert!(!host.ops.iter().any(|op| op.starts_with("destroy")), "unsafe to destroy: {:?}", host.ops);
    }

    #[test]
    fn cleanup_never_deletes_unverified_or_foreign_state() {
        let foreign4 = a("192.0.2.10");
        let lo6 = a("fe80::1");
        let route6 = p("fdf1:1af7:c30d::/48");
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![foreign4, lo6]), ("utun5".to_string(), vec![a("198.18.200.1")])].into(),
            routes: vec![(route6, "utun5".into()), (p("10.20.0.0/16"), "utun4".into())],
            ..MockHost::default()
        };
        let lease = owned_lease("utun4");
        let before_ifaces = host.ifaces.clone();
        let before_routes = host.routes.clone();
        assert_eq!(cleanup_lease(&mut host, &lease, None), Ok(()));
        assert!(host.ops.is_empty(), "no delete on an unverified interface or another interface's route: {:?}", host.ops);
        assert_eq!(host.ifaces, before_ifaces);
        assert_eq!(host.routes, before_routes);
    }

    #[test]
    fn cleanup_never_touches_an_interface_a_live_lease_owns() {
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![a(ME6), a(ME4), a("fe80::1")])].into(),
            routes: vec![(p("fdf1:1af7:c30d::/48"), "utun4".into())],
            ..MockHost::default()
        };
        let lease = owned_lease("utun4");
        let live = Lease { conn: 2, ..lease.clone() };
        let before_ifaces = host.ifaces.clone();
        let before_routes = host.routes.clone();
        let err = cleanup_lease(&mut host, &lease, Some(&live)).unwrap_err();
        assert!(err.contains("live"), "{err}");
        assert!(host.ops.is_empty(), "{:?}", host.ops);
        assert_eq!(host.ifaces, before_ifaces);
        assert_eq!(host.routes, before_routes);
    }

    #[test]
    fn cleanup_removes_only_what_is_left_and_destroys_only_with_an_address_verified_identity() {
        let route6 = p("fdf1:1af7:c30d::/48");
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![a("fe80::1")])].into(),
            routes: vec![(route6, "utun4".into())],
            ..MockHost::default()
        };
        let lease = owned_lease("utun4");
        assert_eq!(cleanup_lease(&mut host, &lease, None), Ok(()));
        assert_eq!(host.routes, vec![], "the stale owned route is removed");
        assert_eq!(
            host.ops,
            vec![format!("remove-route utun4 {route6}")],
            "an interface with no owned address left is not destroyed"
        );
    }

    #[test]
    fn cleanup_propagates_failures_and_verifies_removal_before_destroying() {
        let route6 = p("fdf1:1af7:c30d::/48");
        let route4 = p("198.18.0.0/15");
        let lease = owned_lease("utun4");
        let fresh = || MockHost {
            ifaces: [("utun4".to_string(), vec![a(ME6), a(ME4), a("fe80::1")])].into(),
            routes: vec![(route6, "utun4".into()), (route4, "utun4".into())],
            ..MockHost::default()
        };

        let mut host = fresh();
        host.fail_iface_read = Some("getifaddrs failed".into());
        assert!(cleanup_lease(&mut host, &lease, None).unwrap_err().contains("getifaddrs failed"));
        assert!(host.ops.is_empty());

        let mut host = fresh();
        host.fail_route_read = Some("netstat unreadable".into());
        assert!(cleanup_lease(&mut host, &lease, None).unwrap_err().contains("netstat unreadable"));
        assert!(host.ops.is_empty());

        let mut host = fresh();
        host.fail_remove_addr = Some("ifconfig utun4 inet6: Operation not permitted".into());
        assert!(cleanup_lease(&mut host, &lease, None).unwrap_err().contains("Operation not permitted"));
        assert!(!host.ops.iter().any(|op| op.starts_with("destroy")), "{:?}", host.ops);

        let mut host = fresh();
        host.ignore_remove_addr = true;
        assert!(cleanup_lease(&mut host, &lease, None).unwrap_err().contains("still on utun4"));
        assert!(!host.ops.iter().any(|op| op.starts_with("destroy")), "{:?}", host.ops);

        let mut host = fresh();
        host.fail_remove_route = Some("route delete: Operation not permitted".into());
        assert!(cleanup_lease(&mut host, &lease, None).unwrap_err().contains("Operation not permitted"));
        assert!(!host.ops.iter().any(|op| op.starts_with("destroy")), "{:?}", host.ops);

        let mut host = fresh();
        host.ignore_remove_route = true;
        assert!(cleanup_lease(&mut host, &lease, None).unwrap_err().contains("still on utun4"));
        assert!(!host.ops.iter().any(|op| op.starts_with("destroy")), "{:?}", host.ops);

        let mut host = fresh();
        host.ifaces.remove("utun4");
        host.routes.clear();
        assert_eq!(cleanup_lease(&mut host, &lease, None), Ok(()));
        assert!(host.ops.is_empty(), "an already gone utun needs no commands: {:?}", host.ops);
    }

    /// A descriptor the daemon receives is close-on-exec: a child it spawns
    /// (a shell, a command, an adb server) must not inherit the utun fd and
    /// keep the interface alive after the daemon exits.
    #[cfg(unix)]
    #[test]
    fn a_received_utun_fd_is_close_on_exec_for_children() {
        use std::os::fd::{AsRawFd, IntoRawFd};
        let (a, b) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let owned = owned_fd_cloexec(a.into_raw_fd()).expect("wrap received fd");
        let fd = owned.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0, "utun fd must be close-on-exec");
        let out = crate::process::command("/bin/sh")
            .arg("-c")
            .arg(format!("if [ -e /dev/fd/{fd} ]; then echo open; else echo closed; fi"))
            .output()
            .expect("spawn child");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "closed",
            "a child must not hold the utun fd"
        );
        drop(owned);
        drop(b);
    }

    /// `exit` requests parse strictly and validate to exactly public host
    /// pins, the private ranges, the split halves, off and check, after open.
    #[test]
    fn exit_requests_are_strict() {
        let (own, addrs, subnets) = (vec![a(ME6)], vec![a(ME6)], Vec::new());
        let h = host(&own, &addrs, &subnets);
        for ok in ["exit pin 162.35.114.254/32", "exit pin 2606:4700::1/128", "exit pin 10.0.0.0/8", "exit unpin 192.168.0.0/16", "exit on 4", "exit on 6", "exit on 46", "exit off", "exit check"] {
            let req = parse(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert_eq!(validate(&req, true, &h), Ok(()), "{ok}");
            assert_eq!(validate(&req, false, &h), Err("open first".into()), "{ok}");
        }
        for refused in [
            "exit pin 192.168.0.5/32",
            "exit pin 10.9.0.0/16",
            "exit pin 8.8.0.0/16",
            "exit pin 198.18.0.5/32",
            "exit pin 127.0.0.1/32",
            "exit pin fdf1:1af7:c30d::1/128",
            "exit pin 0.0.0.0/1",
        ] {
            let req = parse(refused).unwrap();
            assert!(validate(&req, true, &h).is_err(), "{refused}");
        }
        let closed = Host { allow_exit: false, ..host(&own, &addrs, &subnets) };
        for refused in ["exit on 4", "exit on 46", "exit pin 162.35.114.254/32"] {
            let err = validate(&parse(refused).unwrap(), true, &closed).unwrap_err();
            assert!(err.contains("not allowed") && err.contains("tunlion up --install"), "{refused}: {err}");
        }
        for still in ["exit off", "exit check", "exit unpin 162.35.114.254/32"] {
            assert_eq!(validate(&parse(still).unwrap(), true, &closed), Ok(()), "{still}: taking down is always allowed");
        }
        for bad in ["exit on", "exit on 5", "exit pin 1.2.3.4/24", "exit pin 1.2.3.4", "exit", "exit off now", "exit via 1.2.3.4/32 192.168.0.1"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// The gateway is read from `route get default`, never from a request:
    /// an address (with its scope), or the interface when the route is a link.
    #[test]
    fn the_default_gateway_is_read_from_route_get() {
        let v4 = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.0.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
        assert_eq!(parse_route_get(v4), Some(Gateway::Via("192.168.0.1".into())));
        let v6 = "   route to: ::\ndestination: default\n    gateway: fe80::1%en0\n  interface: en0\n";
        assert_eq!(parse_route_get(v6), Some(Gateway::Via("fe80::1%en0".into())));
        let link = "   route to: default\ndestination: default\n  interface: ppp0\n";
        assert_eq!(parse_route_get(link), Some(Gateway::Interface("ppp0".into())));
        assert_eq!(parse_route_get("route: writing to routing socket: not in table\n"), None);
    }

    #[test]
    fn pin_routes_name_the_host_or_the_range_and_the_gateway() {
        let host = Pin { net: p("162.35.114.254/32"), gw: Gateway::Via("192.168.0.1".into()) };
        assert_eq!(pin_route_args(true, &host), ["-q", "-n", "add", "-inet", "-host", "162.35.114.254", "192.168.0.1"]);
        let range = Pin { net: p("10.0.0.0/8"), gw: Gateway::Interface("en0".into()) };
        assert_eq!(pin_route_args(false, &range), ["-q", "-n", "delete", "-inet", "-net", "10.0.0.0/8", "-interface", "en0"]);
        let v6 = Pin { net: p("2606:4700::1/128"), gw: Gateway::Via("fe80::1%en0".into()) };
        assert_eq!(pin_route_args(true, &v6)[3..6], ["-inet6", "-host", "2606:4700::1"]);
    }

    /// A new network (or a wake on another one) moves every pin of that
    /// family to the new gateway; no default route keeps them as they are.
    #[test]
    fn pins_move_to_a_new_gateway() {
        let old = Gateway::Via("192.168.0.1".into());
        let new = Gateway::Via("10.0.0.1".into());
        let pins = vec![
            Pin { net: p("162.35.114.254/32"), gw: old.clone() },
            Pin { net: p("2606:4700::1/128"), gw: Gateway::Via("fe80::1%en0".into()) },
        ];
        assert!(repins(&pins, Some(&old), None).is_empty());
        let moved = repins(&pins, Some(&new), None);
        assert_eq!(moved, vec![(pins[0].clone(), Pin { net: pins[0].net, gw: new.clone() })]);
        assert!(repins(&pins, None, None).is_empty(), "offline: nothing to move to");
        let record = pins_record(&pins);
        assert_eq!(parse_pins_record(&record), pins, "{record}");
        assert_eq!(parse_pins_record("garbage\n1.2.3.4/32 via\n"), Vec::new());
    }

    /// A connection that ends takes its exit with it: the split routes on its
    /// utun, then the pins through the gateway, whatever else happens.
    #[test]
    fn a_retired_lease_removes_its_exit_routes_then_its_pins() {
        let pin = Pin { net: p("162.35.114.254/32"), gw: Gateway::Via("192.168.0.1".into()) };
        let mut lease = owned_lease("utun4");
        lease.routes.extend([p("0.0.0.0/1"), p("128.0.0.0/1")]);
        lease.pins.push(pin.clone());
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![a(ME6), a(ME4)])].into(),
            routes: vec![
                (p("fdf1:1af7:c30d::/48"), "utun4".into()),
                (p("198.18.0.0/15"), "utun4".into()),
                (p("0.0.0.0/1"), "utun4".into()),
                (p("128.0.0.0/1"), "utun4".into()),
                (pin.net, "en0".into()),
            ],
            ..MockHost::default()
        };
        assert_eq!(cleanup_lease(&mut host, &lease, None), Ok(()));
        assert!(host.routes.is_empty(), "{:?}", host.routes);
        let pin_at = host.ops.iter().position(|o| o.starts_with("remove-pin")).expect("the pin goes");
        let half_at = host.ops.iter().position(|o| o.ends_with("0.0.0.0/1")).expect("the half goes");
        assert!(half_at < pin_at, "{:?}", host.ops);
        // Even when the utun is already gone.
        let mut gone = MockHost { routes: vec![(pin.net, "en0".into())], ..MockHost::default() };
        assert_eq!(cleanup_lease(&mut gone, &lease, None), Ok(()));
        assert!(gone.routes.is_empty());
    }

    /// The connection's own pins are not "another route": a granted subnet
    /// inside a pinned private range still goes on the utun.
    #[test]
    fn own_pins_do_not_block_a_subnet_route() {
        let (own, addrs, subnets) = (vec![a(ME6)], vec![a(ME6)], Vec::new());
        let mut routes = parse_routes(NETSTAT).unwrap();
        routes.push((p("172.16.0.0/12"), "en0".into()));
        let req = parse("route add 172.20.0.0/16").unwrap();
        let pinned = [p("172.16.0.0/12")];
        let base = host(&own, &addrs, &subnets);
        let foreign = Host { routes: &routes, ..host(&own, &addrs, &subnets) };
        assert!(validate(&req, true, &foreign).is_err(), "someone else's 172.16/12");
        let mine = Host { routes: &routes, own_pins: &pinned, ..base };
        assert_eq!(validate(&req, true, &mine), Ok(()));
    }

    /// A `route get` that answered something other than the default route
    /// (a split half) gives no gateway to pin to.
    #[test]
    fn only_the_default_route_answers_for_the_gateway() {
        let half = "   route to: default\ndestination: 0.0.0.0\n       mask: 128.0.0.0\n  interface: utun6\n";
        assert_eq!(parse_route_get(half), None);
    }

    /// A lease ending removes its split exit halves whatever else fails, and
    /// a half that will not go takes its utun with it, so no Mac is left
    /// with all traffic sent to an interface no one reads.
    #[test]
    fn a_stuck_exit_half_destroys_its_utun() {
        let mut lease = owned_lease("utun4");
        lease.routes.extend([p("0.0.0.0/1"), p("128.0.0.0/1")]);
        let mut host = MockHost {
            ifaces: [("utun4".to_string(), vec![a(ME6), a(ME4)])].into(),
            routes: vec![(p("0.0.0.0/1"), "utun4".into()), (p("128.0.0.0/1"), "utun4".into())],
            fail_remove_route: Some("route: writing to routing socket: busy".into()),
            ..MockHost::default()
        };
        assert!(cleanup_lease(&mut host, &lease, None).is_err());
        assert!(host.ops.iter().any(|o| o == "destroy utun4"), "{:?}", host.ops);
        assert!(host.ops.first().is_some_and(|o| o.ends_with("0.0.0.0/1")), "the halves go first: {:?}", host.ops);
        // A live lease on the same utun name is never touched.
        let mut live = MockHost { routes: vec![(p("0.0.0.0/1"), "utun4".into())], ..MockHost::default() };
        let _ = cleanup_lease(&mut live, &lease, Some(&Lease { conn: 9, ..lease.clone() }));
        assert!(!live.ops.iter().any(|o| o.contains("0.0.0.0/1") || o.starts_with("destroy")), "{:?}", live.ops);
        assert!(split_routes_present(&live.routes));
        assert!(!split_routes_present(&parse_routes(NETSTAT).unwrap()));
    }

    /// `exit status` reports what the session installed as the table holds
    /// it now: a half or pin the system dropped is not reported, a covered
    /// prefix (another route keeps it local) is, and the line round-trips.
    #[test]
    fn exit_status_reads_the_table_not_the_record() {
        let mut lease = owned_lease("utun4");
        lease.routes.extend([p("0.0.0.0/1"), p("128.0.0.0/1")]);
        lease.pins = vec![
            Pin { net: p("162.35.114.254/32"), gw: Gateway::Via("192.168.0.1".into()) },
            Pin { net: p("104.16.0.1/32"), gw: Gateway::Via("192.168.0.1".into()) },
        ];
        lease.covered = vec![p("10.0.0.0/8")];
        let table: Vec<(Prefix, String)> = vec![
            (p("0.0.0.0/1"), "utun4".into()),
            (p("162.35.114.254/32"), "en0".into()),
            (p("10.0.0.0/8"), "utun3".into()),
        ];
        let st = exit_status_of(&lease, &table);
        assert_eq!(st.halves, vec!["0.0.0.0/1".to_string()], "128.0.0.0/1 was dropped");
        assert_eq!(st.pins, vec!["10.0.0.0/8".to_string(), "162.35.114.254/32".to_string()]);
        let line = exit_status_line(&st);
        assert_eq!(parse_exit_status(&line), Ok(st));
        assert_eq!(parse_exit_status("halves=- pins=-"), Ok(ExitStatus::default()));
        assert!(parse_exit_status("halves=0.0.0.0/1").is_err());
        assert_eq!(parse("exit status"), Ok(Request::Exit(ExitRequest::Status)));
        assert!(line.len() < MAX_REPLY);
    }

    #[test]
    fn the_physical_interface_is_the_default_routes() {
        let v4 = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.0.1\n  interface: en0\n";
        assert_eq!(parse_route_interface(v4).as_deref(), Some("en0"));
        let half = "destination: 0.0.0.0\n       mask: 128.0.0.0\n  interface: utun6\n";
        assert_eq!(parse_route_interface(half), None, "a split half is never the physical interface");
    }
}
