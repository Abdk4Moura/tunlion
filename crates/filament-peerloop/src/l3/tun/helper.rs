//! The protocol of tunlion's privileged overlay helpers: the macOS network
//! helper (`utun_helper`, root, launchd) and the Windows overlay service
//! (`overlay_svc`, SYSTEM, the SCM). One request grammar, one policy: both
//! parse every line with [`parse`] and decide it with [`validate`], so the
//! bounds a helper enforces (overlay addresses only; routes inside the
//! overlay, private space or the install-time allowlist, never a default
//! route or one another interface holds; a mesh label the public DNS does
//! not know; exits only when allowed at install) are the same on both. What
//! the person is told about an installed helper (out of date, refresh it) is
//! decided here too ([`protocol_note`], [`refresh`]). Each file beside this
//! one holds only its platform's mechanics.
//!
//! The grammar, one request per line, one reply per line:
//!
//! ```text
//! open <overlay v6>/128 <mtu>   ->  ok <device name>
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
//! Pure; tested on every platform.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tunlion_access::Prefix;

/// The helper protocol's version: the request grammar above and what a
/// helper does with it. The macOS network helper records it in its plist at
/// install (the Windows overlay service records its own service version,
/// `overlay_svc::PROTOCOL`, over this grammar). Bump it ONLY when what a
/// helper accepts or does changes; a tunlion of another build with the same
/// protocol needs no reinstall.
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

/// What the privileged helper is called on this platform, in every sentence
/// about it.
#[cfg(windows)]
pub const HELPER_NAME: &str = "the overlay service";
#[cfg(not(windows))]
pub const HELPER_NAME: &str = "the network helper";

/// The one way a person is told to bring an installed helper up to date.
pub fn refresh(what: &str) -> String {
    format!("{what}; refresh it: tunlion up --install")
}

/// What every helper does once installed, for its install prompt: where it
/// listens and for whom (`endpoint`), what it creates (`device`), and its
/// exit-node sentence (`exits`). The policy sentence and the machine-wide
/// disclosure are the same for both helpers because the policy is
/// ([`validate`]). Pure.
pub fn install_disclosure(endpoint: &str, device: &str, exits: &str) -> Vec<String> {
    vec![
        format!(
            "It listens on {endpoint} (any program you run can use it), serves one session at a \
             time, creates {device}, sets its overlay addresses and the device-name settings, and \
             routes only the overlay and private space (10/8, 172.16/12, 192.168/16, 100.64/10, \
             fc00::/7) that no other interface already uses. Public prefixes need \
             --allow-route <prefix> at install. {exits} It holds no keys. When the daemon stops, \
             it removes {device}, its routes and the names. `tunlion uninstall` removes it."
        ),
        "The kernel overlay is machine-wide, as on every system: other local accounts' programs \
         reach the mesh as this device while it is up, and a private range routed over the mesh \
         stops going to the local gateway."
            .to_string(),
    ]
}

/// What to tell the person about an installed helper's recorded protocol
/// (`installed`, `None` when none was recorded) against this build's
/// (`current`): nothing when they match, else why and [`refresh`]. `helper`
/// names it ("the network helper", "the overlay service"). Pure.
pub fn protocol_note(helper: &str, installed: Option<u32>, current: u32) -> Option<String> {
    match installed {
        Some(p) if p == current => None,
        Some(p) => Some(refresh(&format!("{helper} speaks protocol {p}, this tunlion needs {current}"))),
        None => Some(refresh(&format!("{helper} predates protocol {current}"))),
    }
}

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
        write!(f, "{HELPER_NAME} refused `{}`: {}", self.request, self.reason)
    }
}

impl std::error::Error for Refused {}

/// A public prefix an installer may allow the helper to route
/// (`--allow-route`): a canonical prefix no wider than /8 (IPv4) or /16
/// (IPv6). The macOS network helper and the Windows overlay service both
/// take their allowlist through this. Pure.
pub fn install_allow_route(v: &str) -> Result<Prefix, String> {
    let p: Prefix = v.parse()?;
    let min = if p.addr.is_ipv4() { 8 } else { 16 };
    if p.len < min {
        return Err(format!("--allow-route {p}: wider than /{min}"));
    }
    Ok(p)
}

/// Longest request line accepted: longer than the longest valid request
/// (`dns set` with two 63-byte labels,
/// 135 bytes); a longer line gets an error reply, never the end of the session.
pub(crate) const MAX_LINE: usize = 160;
/// Shortest route prefix accepted, per family. Anything shorter is a default
/// route or one of its halves (`0.0.0.0/1` + `128.0.0.0/1`), which would
/// capture the traffic that carries the overlay.
const MIN_V4_LEN: u8 = 8;
const MIN_V6_LEN: u8 = 16;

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

/// What `exit status` answers: the split halves this session's device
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
pub(crate) const MAX_REPLY: usize = 16 * 1024;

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
pub(crate) fn masked(p: Prefix) -> IpAddr {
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
pub(crate) fn overlaps(a: Prefix, b: Prefix) -> bool {
    Prefix { addr: a.addr, len: a.len.min(b.len) }.contains(b.addr)
}

pub(crate) fn overlay_v6() -> Prefix {
    filament_overlay::prefix_cidr().parse().expect("overlay prefix")
}

pub(crate) fn overlay_v4() -> Prefix {
    filament_overlay::prefix_v4_cidr().parse().expect("overlay v4 prefix")
}

/// Address space a route may use without the installer's allowlist: the
/// overlay, RFC 1918, shared address space (100.64/10) and IPv6 ULA. A route
/// into public space would capture every local user's traffic to it.
pub(crate) fn private_prefixes() -> [Prefix; 5] {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]
        .map(|s| s.parse().expect("built-in prefix"))
}

/// Is all of `net` inside `outer`?
pub(crate) fn within(net: Prefix, outer: Prefix) -> bool {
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
            return Err(refresh(&format!("exit nodes were not allowed when {HELPER_NAME} was installed")));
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

/// A reply on one line: the protocol is one reply per request. Pure.
pub fn one_line(s: &str) -> String {
    s.split(['\n', '\r']).map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("; ")
}

