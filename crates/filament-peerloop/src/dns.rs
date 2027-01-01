//! Device names for native tools: an authoritative-only DNS responder for a
//! device's bare name (`dvps`) and `<device>.<mesh name>` (`dvps.lion`), where
//! the mesh name is the owner's signed, local-only choice.
//!
//! WHERE IT LIVES. At a reserved overlay address, [`RESPONDER_V6`], inside the
//! prefix the kernel already routes to the TUN. A query to it is read by the
//! TUN loop like any other outbound packet and answered by writing the reply
//! back into the TUN: no socket, no port-53 privilege, nothing listening on the
//! host. The OS sends it only the mesh domain (split DNS, `<mesh>` as a
//! routing-only domain) and searches `b.<mesh>` ([`BARE_LABEL`]), which is
//! what makes a bare `ping dvps` work: it arrives as `dvps.b.<mesh>`.
//!
//! WHAT IT ANSWERS, and nothing else:
//!   - A / AAAA for a device name, bare or under the mesh name;
//!   - a served name with no record of the asked type: NOERROR, no answer;
//!   - any other name under the mesh name: NXDOMAIN with the zone's SOA;
//!   - a withheld bare name (shadowed or not yet served): REFUSED with no SOA
//!     in both `label` and `label.b.<mesh>` forms, so resolvers never
//!     negative-cache it before the device name is served;
//!   - everything else: REFUSED. It never recurses and never forwards.
//!
//! NAMES NEVER WIN BY ORDER. A name two devices answer to resolves to nothing
//! (NXDOMAIN). A BARE name the host already resolves elsewhere (the hosts
//! file, its own DNS) is never served bare, directly or as `<name>.b.<mesh>`:
//! then only the host's answer is positive, so the host wins whatever order
//! the OS asks in. `<name>.<mesh>` is ours and is always served. Loopback
//! names are never served in any form.
//! Where names come from is the caller's rule: only proofs and petnames.
//!
//! The codec is hand-written and PURE (bytes in, bytes out), because it parses
//! packets from any local process. Every read is bounds-checked, compression
//! pointers must point strictly backwards and at most `MAX_JUMPS` are followed,
//! and a name is capped at 255 wire bytes. Carried over from the earlier
//! responder draft (#397), without its reverse zones and key-derived aliases.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The responder's reserved overlay address. Inside the overlay /48 and never
/// a device address: those are `PREFIX || SHA256(key)[..10]`, and a key whose
/// hash starts with 64 zero bits is a preimage search. `add_peer` refuses it.
pub const RESPONDER_V6: Ipv6Addr = Ipv6Addr::new(0xfdf1, 0x1af7, 0xc30d, 0, 0, 0, 0, 0x53);
pub const DNS_PORT: u16 = 53;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;

pub const NOERROR: u8 = 0;
pub const FORMERR: u8 = 1;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;
pub const REFUSED: u8 = 5;

/// A name moves when a device is renamed or removed; resolvers must not hold it.
const ANSWER_TTL: u32 = 60;
/// The SOA minimum: a device that just joined resolves within seconds.
const NEGATIVE_TTL: u32 = 5;
const MAX_NAME: usize = 255;
const MAX_JUMPS: usize = 16;

/// Names the host itself owns, never served whatever a device is called.
const HOST_NAMES: &[&str] = &["localhost", "localhost4", "localhost6", "localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"];

/// Domains a mesh name may not take: special-use names (RFC 6761, 6762, 7686,
/// 8375, 9476) whose resolution the OS already defines, and `internal` (left
/// to private networks, which use it for their own names).
const RESERVED_MESH: &[&str] =
    &["local", "localhost", "localdomain", "arpa", "invalid", "onion", "test", "example", "home", "alt", "internal"];

// ------------------------------------------------------------------- names --

/// A DNS label, lower-case: 1..=63 of [a-z0-9-], no leading or trailing hyphen.
/// The same rule as `tunlion_access::names::label_ok`.
pub fn label_ok(x: &str) -> bool {
    !x.is_empty()
        && x.len() <= 63
        && x.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !x.starts_with('-')
        && !x.ends_with('-')
}

/// Canonical form: trimmed, no trailing dot, lower-case.
pub fn canonical(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Why a mesh name cannot be used, or `None` when it can. Pure: the upstream
/// check (a mesh name that is a real top-level domain) is the caller's.
pub fn mesh_name_problem(name: &str) -> Option<String> {
    let n = canonical(name);
    if !label_ok(&n) {
        return Some(format!("'{name}' is not a DNS label: use a-z, 0-9 and inner hyphens, 1 to 63 characters, no dots"));
    }
    if n.bytes().all(|c| c.is_ascii_digit()) {
        return Some(format!("'{name}' is all digits, which resolvers read as an address"));
    }
    if RESERVED_MESH.contains(&n.as_str()) || HOST_NAMES.contains(&n.as_str()) {
        return Some(format!("'{n}' is a special-use name the system already resolves"));
    }
    None
}

/// The sub-label bare names travel under: the OS's search domain is
/// `b.<mesh>`, so a bare `printer` reaches the responder as
/// `printer.b.<mesh>`, while `<mesh>` itself is routing-only. The shadow check
/// applies under `b.<mesh>`: when `printer` resolves elsewhere on the host,
/// this answers NXDOMAIN and only the host's answer is positive, so the host
/// wins whatever order the OS asks its resolvers in. No device may be named
/// `b`.
pub const BARE_LABEL: &str = "b";

/// The search domain for bare names under mesh `mesh`.
pub fn bare_domain(mesh: &str) -> String {
    format!("{BARE_LABEL}.{mesh}")
}

/// Characters in the mesh label: 50 bits.
pub const MESH_LABEL_LEN: usize = 10;

/// How native tools spell a device here: `<name>.<mesh name>`, or the bare
/// name while no mesh name is set. Pure.
pub fn device_host(name: &str, mesh: Option<&str>) -> String {
    let name = name.to_ascii_lowercase();
    match mesh {
        Some(m) => format!("{name}.{m}"),
        None => name,
    }
}

/// The mesh label, for LOCAL resolution only (`<device>.<label>` on the
/// mesh's own devices): the first 50 bits of the mesh root (the genesis
/// credential's fingerprint, which every member holds as its mesh ID), in
/// lower-case RFC 4648 base32. It is derived the way design section 20
/// derives the tunlion.net label, but it is not that public name: the public
/// label is only what the publish service confirms (longer on a collision).
/// Every device of one mesh computes the same label, and it changes only with
/// a new genesis. Pure.
pub fn mesh_label(root: &[u8; 32]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut bits: u64 = 0;
    for b in &root[..8] {
        bits = (bits << 8) | *b as u64;
    }
    (0..MESH_LABEL_LEN).map(|i| ALPHABET[((bits >> (59 - 5 * i)) & 31) as usize] as char).collect()
}

/// What an Android `VpnService.Builder` is given for device names:
/// `addDnsServer(server)` and `addSearchDomain` for each of `search`.
/// Android has no split DNS for a VPN: its DNS server answers every lookup
/// on the device, so there (and only there) the responder must forward names
/// outside the mesh to the underlying network's resolvers, over a socket the
/// VPN does not capture (`VpnService.protect`). With no mesh name, bare names
/// still reach it as single labels, so the server is given and no search
/// domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnDns {
    pub server: Ipv6Addr,
    pub search: Vec<String>,
}

/// The Builder's DNS settings for `mesh` (an invalid name counts as none). Pure.
pub fn vpn_dns(mesh: Option<&str>) -> VpnDns {
    let mesh = mesh.map(canonical).filter(|m| mesh_name_problem(m).is_none());
    VpnDns { server: RESPONDER_V6, search: mesh.map(|m| bare_domain(&m)).into_iter().collect() }
}

/// Can `name` be served at all (before any host check)?
pub fn servable(name: &str) -> bool {
    let n = canonical(name);
    label_ok(&n) && !n.bytes().all(|c| c.is_ascii_digit()) && !HOST_NAMES.contains(&n.as_str()) && n != BARE_LABEL
}

/// The names a hosts file gives. Pure.
pub fn hosts_file_names(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let t = line.split('#').next().unwrap_or("");
        for name in t.split_whitespace().skip(1) {
            out.insert(canonical(name));
        }
    }
    out
}

/// The domain among `domains` that `label` would capture as a mesh name: one
/// equal to it, or one under it (`lan` captures `office.lan`). Pure.
pub fn domain_taken<'a>(label: &str, domains: &'a [String]) -> Option<&'a str> {
    let l = canonical(label);
    domains
        .iter()
        .map(|d| d.trim_start_matches('~'))
        .find(|d| {
            let d = canonical(d);
            !d.is_empty() && (d == l || d.ends_with(&format!(".{l}")))
        })
}

/// Every domain systemd-resolved holds, from its Manager `Domains` property
/// (`(ifindex, domain, routing_only)`; index 0 is global), except those of
/// link `skip` (ours; 0 skips nothing). Routing-only domains keep no `~`.
/// The root route `.` is no domain. Pure.
pub fn resolved_domains(rows: &[(i32, String, bool)], skip: i32) -> Vec<String> {
    rows.iter()
        .filter(|(i, _, _)| skip == 0 || *i != skip)
        .map(|(_, d, _)| canonical(d.trim_start_matches('~')))
        .filter(|d| !d.is_empty())
        .collect()
}

/// Fold verdicts about one name's forms: any form resolving means it
/// resolves; all absent means absent; anything else is unsettled. Pure.
pub fn fold_verdicts(v: &[Upstream]) -> Upstream {
    if v.contains(&Upstream::Resolves) {
        Upstream::Resolves
    } else if !v.is_empty() && v.iter().all(|x| *x == Upstream::Absent) {
        Upstream::Absent
    } else {
        Upstream::Unknown
    }
}

/// One device in the zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub v6: Ipv6Addr,
    pub v4: Option<Ipv4Addr>,
}

/// One service a device serves: its name and port, and the device by its v6
/// overlay address (the device's entry gives the addresses). From the live
/// publishes only (`tunlion_access::Engine::services`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Svc {
    pub name: String,
    pub device: Ipv6Addr,
    pub port: u16,
    /// Served by its bare name: its device is one of the owner's own. Any
    /// other device's service answers only under this device's name for
    /// that device (`<service>.<device>`), so a device that is not the
    /// owner's never takes a bare name here.
    pub bare: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Lookup<'a> {
    Found(&'a Entry),
    /// A service: the device that serves it, and its port.
    Service(&'a Entry, &'a Svc),
    /// More than one device (or service) answers to the name: it resolves to
    /// nothing.
    Ambiguous,
    /// A bare name the host resolves elsewhere: never served bare.
    Shadowed,
    Unknown,
    /// Not under the mesh name and not a bare label: not ours.
    NotOurs,
}

impl<'a> Lookup<'a> {
    /// The device whose addresses the name resolves to.
    pub fn entry(&self) -> Option<&'a Entry> {
        match self {
            Lookup::Found(e) | Lookup::Service(e, _) => Some(e),
            _ => None,
        }
    }
}

/// What a name asks for, once the apex and the search sub-label are gone.
enum Asked<'q> {
    /// One label: a device or a service, bare (`x`, `x.b.<mesh>`) or not
    /// (`x.<mesh>`, ours, never shadowed).
    One(&'q str, bool),
    /// `<service>.<device>`: under the mesh name, or as the OS searched it
    /// (`<service>.<device>.b.<mesh>`), or (`true`) with no domain at all:
    /// typed to tunlion, or asked on a VPN with no split DNS, where a name
    /// that is not a service here is not ours.
    Qualified(&'q str, &'q str, bool),
}

/// The names served, keyed by device (its v6 address is the hash of its key,
/// so one device listed under several links is one entry).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Zone {
    /// The mesh label (the root-derived default name).
    mesh: Option<String>,
    /// The owner's optional local mesh name, resolved alongside the label.
    local_name: Option<String>,
    entries: Vec<Entry>,
    /// Services of the devices in `entries` and of this device.
    services: Vec<Svc>,
    /// This device: never served as a device name here, but its services
    /// resolve on it like anyone's (`http://jellyfin` on the machine that
    /// shares it).
    own: Option<Entry>,
    shadowed: BTreeSet<String>,
}

impl Zone {
    /// `shadowed`: names the host already resolves (hosts file, upstream DNS)
    /// or has not been able to check yet. They are never served bare.
    pub fn new<I: IntoIterator<Item = Entry>>(mesh: Option<&str>, entries: I, shadowed: &BTreeSet<String>) -> Zone {
        let mut out: Vec<Entry> = Vec::new();
        for mut e in entries {
            e.name = canonical(&e.name);
            if !servable(&e.name) {
                continue;
            }
            match out.iter_mut().find(|x| x.name == e.name && x.v6 == e.v6) {
                Some(x) => x.v4 = x.v4.or(e.v4),
                None => out.push(e),
            }
        }
        out.sort_by(|a, b| (&a.name, a.v6).cmp(&(&b.name, b.v6)));
        let mesh = mesh.map(canonical).filter(|m| mesh_name_problem(m).is_none());
        Zone {
            mesh,
            local_name: None,
            entries: out,
            services: Vec::new(),
            own: None,
            shadowed: shadowed.iter().map(|s| canonical(s)).collect(),
        }
    }

    /// This device, for its own services only (see `own`).
    pub fn with_own(mut self, own: Option<Entry>) -> Zone {
        self.own = own.map(|mut e| {
            e.name = canonical(&e.name);
            e
        });
        self
    }

    /// The devices a service can be on: the zone's and this one.
    fn hosts(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().chain(self.own.iter())
    }

    /// Also answer the services these devices serve (call after
    /// [`Zone::with_own`]). A service of a device not in the zone, or whose
    /// name cannot be a label, is left out.
    pub fn with_services<I: IntoIterator<Item = Svc>>(mut self, services: I) -> Zone {
        let mut svcs: Vec<Svc> = services
            .into_iter()
            .map(|mut s| {
                s.name = canonical(&s.name);
                s
            })
            .filter(|s| servable(&s.name) && self.hosts().any(|e| e.v6 == s.device))
            .collect();
        svcs.sort();
        svcs.dedup();
        self.services = svcs;
        self
    }

    /// Also answer under the local mesh name (the owner-signed mesh name), when valid
    /// and not the label itself.
    pub fn with_local_name(mut self, name: Option<&str>) -> Zone {
        self.local_name = name.map(canonical).filter(|a| mesh_name_problem(a).is_none() && Some(a) != self.mesh.as_ref());
        self
    }

    /// The mesh label: the domain registered first, whose `b.<label>` is the
    /// search domain.
    pub fn mesh(&self) -> Option<&str> {
        self.mesh.as_deref()
    }

    pub fn local_name(&self) -> Option<&str> {
        self.local_name.as_deref()
    }

    /// Every domain this zone answers under: the label, then the local mesh name.
    pub fn apexes(&self) -> Vec<&str> {
        self.mesh.iter().chain(self.local_name.iter()).map(String::as_str).collect()
    }

    /// The apex `qname` is at or under, if any.
    fn apex_of(&self, qname: &str) -> Option<&str> {
        self.apexes().into_iter().find(|a| qname == *a || qname.ends_with(&format!(".{a}")))
    }

    /// What a query names: a bare label, `<label>.b.<mesh>` (a bare name the
    /// OS expanded with its search domain), `<label>.<mesh>`, or a service
    /// qualified by its device in the same forms. `None`: not a form of ours.
    fn asked<'q>(&self, q: &'q str) -> Option<Asked<'q>> {
        let (rest, apexed) = match self.apexes().into_iter().find(|a| q.ends_with(&format!(".{a}"))) {
            Some(a) => (&q[..q.len() - a.len() - 1], true),
            None => (q, false),
        };
        let labels: Vec<&'q str> = rest.split('.').collect();
        match (labels.as_slice(), apexed) {
            ([l], false) => Some(Asked::One(l, true)),
            // Typed to tunlion (the proxy, a dial) with no domain.
            ([s, d], false) => Some(Asked::Qualified(s, d, true)),
            ([l, b], true) if *b == BARE_LABEL => Some(Asked::One(l, true)),
            ([l], true) => Some(Asked::One(l, false)),
            ([s, d, b], true) if *b == BARE_LABEL => Some(Asked::Qualified(s, d, false)),
            ([s, d], true) => Some(Asked::Qualified(s, d, false)),
            _ => None,
        }
    }

    /// THE name rule, for devices and services alike. Resolve `name` as
    /// typed (`dvps`, `dvps.<mesh>`, `dvps.b.<mesh>`, `jellyfin`,
    /// `jellyfin.home-nas`, `jellyfin.home-nas.<mesh>`; any case, trailing
    /// dot). A name two devices or services share resolves to nothing; a
    /// service is always reachable qualified by its device's name. Pure.
    pub fn lookup(&self, name: &str) -> Lookup<'_> {
        let q = canonical(name);
        match self.asked(&q) {
            None => Lookup::NotOurs,
            Some(Asked::One(label, bare)) => {
                // Only a bare name can shadow a real host: `<label>.<mesh>` is ours.
                if bare && self.shadowed.contains(label) {
                    return Lookup::Shadowed;
                }
                // A device name is the device's: services never make it
                // ambiguous (the device rule decides among devices alone).
                let mut devices = self.entries.iter().filter(|e| e.name == label);
                match (devices.next(), devices.next()) {
                    (Some(e), None) => return Lookup::Found(e),
                    (Some(_), Some(_)) => return Lookup::Ambiguous,
                    (None, _) => {}
                }
                // Then a service of the owner's own devices (or this one).
                let own = self.own.as_ref().map(|e| e.v6);
                let mut hits = self
                    .services
                    .iter()
                    .filter(|s| s.name == label && (s.bare || Some(s.device) == own))
                    .filter_map(|s| self.hosts().find(|e| e.v6 == s.device).map(|e| Lookup::Service(e, s)));
                match (hits.next(), hits.next()) {
                    (None, _) => Lookup::Unknown,
                    (Some(l), None) => l,
                    (Some(_), Some(_)) => Lookup::Ambiguous,
                }
            }
            Some(Asked::Qualified(svc, dev, no_domain)) => {
                let mut devs = self.hosts().filter(|e| e.name == dev && servable(&e.name));
                let found = match (devs.next(), devs.next()) {
                    (None, _) => Lookup::Unknown,
                    (Some(e), None) => match self.services.iter().find(|s| s.device == e.v6 && s.name == svc) {
                        Some(s) => Lookup::Service(e, s),
                        None => Lookup::Unknown,
                    },
                    (Some(_), Some(_)) => Lookup::Ambiguous,
                };
                match found {
                    Lookup::Service(..) => found,
                    _ if no_domain => Lookup::NotOurs,
                    other => other,
                }
            }
        }
    }

    /// The device names the bare form resolves to now: not shadowed or ambiguous.
    pub fn served_names(&self) -> BTreeSet<String> {
        let mut names: Vec<&str> = self.entries.iter().map(|e| e.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names
            .into_iter()
            .filter(|n| matches!(self.lookup(n), Lookup::Found(_)))
            .map(str::to_string)
            .collect()
    }

    /// Every service with the name it answers to: its bare name when that
    /// means it alone, else `<service>.<device>`; with its device and port.
    /// For status and listings, which say what the zone decides.
    pub fn service_names(&self) -> Vec<(String, &Entry, &Svc)> {
        self.services
            .iter()
            .filter_map(|s| {
                let e = self.hosts().find(|e| e.v6 == s.device)?;
                let bare = matches!(self.lookup(&s.name), Lookup::Service(_, x) if x == s);
                let name = if bare { s.name.clone() } else { format!("{}.{}", s.name, e.name) };
                matches!(self.lookup(&name), Lookup::Service(_, x) if x == s).then_some((name, e, s))
            })
            .collect()
    }

    /// The same names with no bare name withheld. Shadowing decides what the
    /// host's own tools see; a name a peer sent to this device (a dial, the
    /// front door's `Host`) means a device or service here.
    pub fn without_shadows(&self) -> Zone {
        Zone { shadowed: BTreeSet::new(), ..self.clone() }
    }

    /// This device's own entry, when the zone holds it.
    pub fn own(&self) -> Option<&Entry> {
        self.own.as_ref()
    }

    /// The services the zone serves.
    pub fn services(&self) -> &[Svc] {
        &self.services
    }

    /// Does the zone hold this device (a peer's entry, or this one)?
    pub fn holds_device(&self, v6: &Ipv6Addr) -> bool {
        self.hosts().any(|e| e.v6 == *v6)
    }

    /// Every bare label the zone would serve: device and service names (the
    /// host check asks about each).
    pub fn bare_candidates(&self) -> BTreeSet<String> {
        self.entries.iter().map(|e| e.name.clone()).chain(self.services.iter().map(|s| s.name.clone())).collect()
    }

    /// The one device `name` means, or nothing. A service name means the
    /// device that serves it.
    pub fn resolve(&self, name: &str) -> Option<&Entry> {
        self.lookup(name).entry()
    }

    /// Every name and why it is not served (ambiguous or shadowed), for status.
    pub fn unserved(&self) -> Vec<(String, &'static str)> {
        let mut names: Vec<&str> = self.entries.iter().map(|e| e.name.as_str()).chain(self.services.iter().map(|s| s.name.as_str())).collect();
        names.sort_unstable();
        names.dedup();
        names
            .into_iter()
            .filter_map(|n| match self.lookup(n) {
                Lookup::Ambiguous => Some((n.to_string(), "more than one device or service has this name")),
                Lookup::Shadowed => Some((n.to_string(), "the bare name resolves elsewhere on this host (or is not checked yet); the mesh-qualified name still works")),
                _ => None,
            })
            .collect()
    }
}

// -------------------------------------------------------------------- wire --

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    Short,
    BadLabel,
    NameTooLong,
    PointerLoop,
}

fn u16_at(msg: &[u8], at: usize) -> Result<u16, WireError> {
    let b = msg.get(at..at.checked_add(2).ok_or(WireError::Short)?).ok_or(WireError::Short)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

/// Read a (possibly compressed) name at `start`: its labels and the offset just
/// past it where it started. Pointers must point strictly backwards, at most
/// `MAX_JUMPS` are followed, and the expanded name is at most `MAX_NAME` bytes.
pub fn read_name(msg: &[u8], start: usize) -> Result<(Vec<Vec<u8>>, usize), WireError> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total = 0usize;
    loop {
        let len = *msg.get(pos).ok_or(WireError::Short)? as usize;
        match len & 0xC0 {
            0x00 if len == 0 => {
                total += 1;
                if total > MAX_NAME {
                    return Err(WireError::NameTooLong);
                }
                return Ok((labels, end.unwrap_or(pos + 1)));
            }
            0x00 => {
                let label = msg.get(pos + 1..pos + 1 + len).ok_or(WireError::Short)?;
                total += 1 + len;
                if total > MAX_NAME {
                    return Err(WireError::NameTooLong);
                }
                labels.push(label.to_vec());
                pos += 1 + len;
            }
            0xC0 => {
                let lo = *msg.get(pos + 1).ok_or(WireError::Short)? as usize;
                let target = ((len & 0x3F) << 8) | lo;
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_JUMPS || target >= pos {
                    return Err(WireError::PointerLoop);
                }
                pos = target;
            }
            _ => return Err(WireError::BadLabel),
        }
    }
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    for l in name.split('.').filter(|l| !l.is_empty()) {
        out.push(l.len() as u8);
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// The SOA of the zone named here (its apex).
    Soa(String),
    /// Any other record type, by number (only ever decoded, never served).
    Other(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub rcode: u8,
    pub authoritative: bool,
    pub answers: Vec<Rdata>,
    /// `Some(apex)`: that zone's SOA in the authority section (negative answers).
    pub soa: Option<String>,
}

impl Answer {
    fn refused() -> Answer {
        Answer { rcode: REFUSED, authoritative: false, answers: Vec::new(), soa: None }
    }
    fn found(answers: Vec<Rdata>) -> Answer {
        Answer { rcode: NOERROR, authoritative: true, answers, soa: None }
    }
    fn negative(rcode: u8, apex: Option<&str>) -> Answer {
        Answer { rcode, authoritative: true, answers: Vec::new(), soa: apex.map(str::to_string) }
    }
}

/// Decide the answer for one question. Pure.
pub fn answer(labels: &[Vec<u8>], qtype: u16, qclass: u16, zone: &Zone) -> Answer {
    if qclass != CLASS_IN && qclass != CLASS_ANY {
        return Answer::refused();
    }
    // A label we could never have issued (a dot, a space, anything but
    // a-z 0-9 and inner hyphens) names nothing of ours.
    if labels.is_empty() || labels.iter().any(|l| !label_ok(&String::from_utf8_lossy(l).to_ascii_lowercase())) {
        return Answer::refused();
    }
    let qname = labels.iter().map(|l| String::from_utf8_lossy(l).to_ascii_lowercase()).collect::<Vec<_>>().join(".");
    let apex = zone.apex_of(&qname);
    let bare_apex = apex.map(bare_domain);
    if Some(qname.as_str()) == bare_apex.as_deref() {
        // `b.<mesh>` exists (it holds the bare names) and has no records.
        return Answer::negative(NOERROR, apex);
    }
    if Some(qname.as_str()) == apex {
        return if matches!(qtype, TYPE_SOA | TYPE_ANY) {
            Answer::found(vec![Rdata::Soa(qname)])
        } else {
            Answer::negative(NOERROR, apex)
        };
    }
    // A name with a dot and none of our domains is not ours on the wire:
    // on a VPN with no split DNS every lookup reaches this stub, and
    // `<x>.<y>` must never be taken for a service of a device named `y`
    // (the form stays for names typed to tunlion: a dial, the proxy).
    if apex.is_none() && qname.contains('.') {
        return Answer::refused();
    }
    match zone.lookup(&qname) {
        // Deeper under our own apex (`x.y.<mesh>`): we are the authority, and
        // there is no such name.
        Lookup::NotOurs if apex.is_some_and(|a| qname.ends_with(&format!(".{a}"))) => Answer::negative(NXDOMAIN, apex),
        Lookup::NotOurs => Answer::refused(),
        Lookup::Found(e) | Lookup::Service(e, _) => {
            let mut out = Vec::new();
            if matches!(qtype, TYPE_A | TYPE_ANY) {
                out.extend(e.v4.map(Rdata::A));
            }
            if matches!(qtype, TYPE_AAAA | TYPE_ANY) {
                out.push(Rdata::Aaaa(e.v6));
            }
            if out.is_empty() { Answer::negative(NOERROR, apex) } else { Answer::found(out) }
        }
        // A withheld bare name is not ours to deny: the host's other
        // resolvers may know it, and refusing without a SOA keeps the
        // resolver from negative-caching a name we may serve moments later.
        Lookup::Shadowed => Answer::refused(),
        Lookup::Ambiguous | Lookup::Unknown if is_bare_form(&qname, apex) => Answer::refused(),
        Lookup::Ambiguous | Lookup::Unknown => Answer::negative(NXDOMAIN, apex),
    }
}

/// Is `qname` in a bare-name form: a single label, or `<label>.b.<mesh>`?
/// Those are the forms a withheld device name must refuse, never deny. Pure.
fn is_bare_form(qname: &str, apex: Option<&str>) -> bool {
    !qname.contains('.')
        || apex.is_some_and(|a| {
            qname.strip_suffix(&format!(".{}", bare_domain(a))).is_some_and(|label| !label.contains('.'))
        })
}

fn header_only(id: u16, rd: u16, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(0x8000 | rd | rcode as u16).to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out
}

fn soa_rdata(apex: &str) -> Vec<u8> {
    let mut r = Vec::with_capacity(64);
    push_name(&mut r, apex);
    push_name(&mut r, &format!("hostmaster.{apex}"));
    for v in [1u32, 3600, 600, 86400, NEGATIVE_TTL] {
        r.extend_from_slice(&v.to_be_bytes());
    }
    r
}

fn record(out: &mut Vec<u8>, ty: u16, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

/// Answer one DNS message. `None` when there is nothing to answer: a message
/// too short to carry an id, or a response (never answering one keeps two
/// responders from looping).
pub fn respond(msg: &[u8], zone: &Zone) -> Option<Vec<u8>> {
    if msg.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let rd = flags & 0x0100;
    if (flags >> 11) & 0xF != 0 {
        return Some(header_only(id, rd, NOTIMP));
    }
    if u16_at(msg, 4).ok() != Some(1) {
        return Some(header_only(id, rd, FORMERR));
    }
    let Ok((labels, after)) = read_name(msg, 12) else {
        return Some(header_only(id, rd, FORMERR));
    };
    let (Ok(qtype), Ok(qclass)) = (u16_at(msg, after), u16_at(msg, after + 2)) else {
        return Some(header_only(id, rd, FORMERR));
    };
    let a = answer(&labels, qtype, qclass, zone);

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&id.to_be_bytes());
    let mut f: u16 = 0x8000 | rd | a.rcode as u16;
    if a.authoritative {
        f |= 0x0400;
    }
    out.extend_from_slice(&f.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(a.answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&(a.soa.is_some() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // The question as asked: case preserved for resolvers using 0x20 mixing.
    for l in &labels {
        out.push(l.len() as u8);
        out.extend_from_slice(l);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&qclass.to_be_bytes());
    for r in &a.answers {
        out.extend_from_slice(&[0xC0, 0x0C]);
        match r {
            Rdata::A(v4) => record(&mut out, TYPE_A, ANSWER_TTL, &v4.octets()),
            Rdata::Aaaa(v6) => record(&mut out, TYPE_AAAA, ANSWER_TTL, &v6.octets()),
            Rdata::Soa(apex) => record(&mut out, TYPE_SOA, NEGATIVE_TTL, &soa_rdata(apex)),
            Rdata::Other(_) => {}
        }
    }
    if let Some(apex) = &a.soa {
        push_name(&mut out, apex);
        record(&mut out, TYPE_SOA, NEGATIVE_TTL, &soa_rdata(apex));
    }
    Some(out)
}

/// A query for `name`/`qtype` (RD set, as a stub resolver sends it).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, WireError> {
    let name = name.trim().trim_end_matches('.');
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    let mut total = 1usize;
    if !name.is_empty() {
        for l in name.split('.') {
            if l.is_empty() || l.len() > 63 {
                return Err(WireError::BadLabel);
            }
            total += 1 + l.len();
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
    }
    if total > MAX_NAME {
        return Err(WireError::NameTooLong);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: u16,
    pub rcode: u8,
    pub authoritative: bool,
    pub answers: Vec<Rdata>,
    pub soa: Option<String>,
}

fn dotted(labels: &[Vec<u8>]) -> String {
    labels.iter().map(|l| String::from_utf8_lossy(l).to_ascii_lowercase()).collect::<Vec<_>>().join(".")
}

/// Decode a response.
pub fn parse_response(msg: &[u8]) -> Result<Response, WireError> {
    let id = u16_at(msg, 0)?;
    let flags = u16_at(msg, 2)?;
    let qd = u16_at(msg, 4)?;
    let an = u16_at(msg, 6)?;
    let ns = u16_at(msg, 8)?;
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, after) = read_name(msg, pos)?;
        u16_at(msg, after + 2)?;
        pos = after + 4;
    }
    let mut answers = Vec::new();
    let mut soa = None;
    for i in 0..(an as usize + ns as usize) {
        let (owner, after) = read_name(msg, pos)?;
        let ty = u16_at(msg, after)?;
        let rdlen = u16_at(msg, after + 8)? as usize;
        let start = after + 10;
        let rdata = msg.get(start..start + rdlen).ok_or(WireError::Short)?;
        pos = start + rdlen;
        let rec = match (ty, rdlen) {
            (TYPE_A, 4) => Rdata::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
            (TYPE_AAAA, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rdata);
                Rdata::Aaaa(Ipv6Addr::from(o))
            }
            (TYPE_SOA, _) => Rdata::Soa(dotted(&owner)),
            (t, _) => Rdata::Other(t),
        };
        match (i < an as usize, rec) {
            (true, r) => answers.push(r),
            (false, Rdata::Soa(apex)) => soa = Some(apex),
            _ => {}
        }
    }
    Ok(Response { id, rcode: (flags & 0xF) as u8, authoritative: flags & 0x0400 != 0, answers, soa })
}

// ----------------------------------------------------------------- packets --

fn sum16(mut acc: u64, bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(2);
    for c in &mut chunks {
        acc += u16::from_be_bytes([c[0], c[1]]) as u64;
    }
    if let [last] = chunks.remainder() {
        acc += (*last as u64) << 8;
    }
    acc
}

fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    acc as u16
}

fn udp6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, udp: &[u8]) -> u16 {
    let mut acc = sum16(0, &src.octets());
    acc = sum16(acc, &dst.octets());
    acc = sum16(acc, &(udp.len() as u32).to_be_bytes());
    acc = sum16(acc, &[0, 0, 0, 17]);
    acc = sum16(acc, udp);
    match !fold(acc) {
        0 => 0xFFFF,
        c => c,
    }
}

/// A DNS datagram addressed to the responder: its client, source port and
/// query bytes. `None` for anything that is not an IPv6 UDP/53 packet to the
/// responder with a well-formed UDP header.
fn parse_udp6_query(pkt: &[u8]) -> Option<(Ipv6Addr, u16, &[u8])> {
    if pkt.len() < 48 || pkt[0] >> 4 != 6 || pkt[6] != 17 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if pkt.len() < 40 + payload_len || payload_len < 8 {
        return None;
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(&pkt[24..40]);
    if Ipv6Addr::from(a) != RESPONDER_V6 {
        return None;
    }
    a.copy_from_slice(&pkt[8..24]);
    let client = Ipv6Addr::from(a);
    let udp = &pkt[40..40 + payload_len];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if dport != DNS_PORT || ulen < 8 || ulen > payload_len {
        return None;
    }
    Some((client, sport, &udp[8..ulen]))
}

/// Wrap one DNS reply in an IPv6 UDP packet from the responder to `client`.
pub fn wrap_udp6_response(client: Ipv6Addr, sport: u16, dns: &[u8]) -> Vec<u8> {
    let ulen_out = 8 + dns.len();
    let mut out_udp = Vec::with_capacity(ulen_out);
    out_udp.extend_from_slice(&DNS_PORT.to_be_bytes());
    out_udp.extend_from_slice(&sport.to_be_bytes());
    out_udp.extend_from_slice(&(ulen_out as u16).to_be_bytes());
    out_udp.extend_from_slice(&[0, 0]);
    out_udp.extend_from_slice(dns);
    let ck = udp6_checksum(&RESPONDER_V6, &client, &out_udp);
    out_udp[6..8].copy_from_slice(&ck.to_be_bytes());

    let mut out = Vec::with_capacity(40 + ulen_out);
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&(ulen_out as u16).to_be_bytes());
    out.push(17);
    out.push(64);
    out.extend_from_slice(&RESPONDER_V6.octets());
    out.extend_from_slice(&client.octets());
    out.extend_from_slice(&out_udp);
    out
}

/// What the responder does with a query on the VPN path. Android has no split
/// DNS: the VPN server sees every lookup. Names the zone refuses (anything not
/// ours, and a bare name the host may resolve itself) are forwarded to the
/// phone's own upstream DNS so normal DNS keeps working; authoritative answers
/// (including NXDOMAIN under a mesh apex) are answered locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VpnQuery {
    Reply(Vec<u8>),
    Forward { client: Ipv6Addr, sport: u16, query: Vec<u8> },
}

/// Decide one VPN DNS packet. `None` when the packet is not a query the
/// responder should handle.
pub fn vpn_query(pkt: &[u8], zone: &Zone) -> Option<VpnQuery> {
    let (client, sport, query) = parse_udp6_query(pkt)?;
    let reply = respond(query, zone)?;
    let rcode = reply.get(3).copied().unwrap_or(0) as u16 & 0x0F;
    if rcode == REFUSED as u16 {
        Some(VpnQuery::Forward { client, sport, query: query.to_vec() })
    } else {
        Some(VpnQuery::Reply(wrap_udp6_response(client, sport, &reply)))
    }
}

/// If `pkt` is an IPv6 UDP datagram to the responder's port 53, the IPv6
/// packet that answers it. `None` for anything else, extension headers and
/// malformed UDP included: a stub resolver sends neither.
pub fn udp6_reply(pkt: &[u8], zone: &Zone) -> Option<Vec<u8>> {
    let (client, sport, query) = parse_udp6_query(pkt)?;
    let dns = respond(query, zone)?;
    Some(wrap_udp6_response(client, sport, &dns))
}

// --------------------------------------------------------- upstream checks --

/// What an upstream lookup said about a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// It resolves (an address or a delegation): never serve it.
    Resolves,
    /// NXDOMAIN, or an answer with no records of the asked type.
    Absent,
    /// No usable answer (timeout, SERVFAIL, nothing configured).
    Unknown,
}

/// Fold the responses to one name's queries: any record means it resolves;
/// all answered and empty means absent; anything else is unknown. Pure.
pub fn upstream_verdict(responses: &[Option<Response>]) -> Upstream {
    if responses.iter().flatten().any(|r| r.rcode == NOERROR && !r.answers.is_empty()) {
        return Upstream::Resolves;
    }
    if !responses.is_empty() && responses.iter().all(|r| matches!(r, Some(r) if r.rcode == NXDOMAIN || r.rcode == NOERROR)) {
        return Upstream::Absent;
    }
    Upstream::Unknown
}

/// The nameservers and search domains of a resolv.conf. Pure.
pub fn resolv_conf(text: &str) -> (Vec<std::net::IpAddr>, Vec<String>) {
    let mut servers = Vec::new();
    let mut search = Vec::new();
    for line in text.lines() {
        let mut words = line.split('#').next().unwrap_or("").split_whitespace();
        match words.next() {
            Some("nameserver") => {
                if let Some(ip) = words.next().and_then(|w| w.split('%').next()?.parse().ok()) {
                    servers.push(ip);
                }
            }
            Some("search") | Some("domain") => search.extend(words.map(canonical).filter(|d| !d.is_empty())),
            _ => {}
        }
    }
    (servers, search)
}

/// The absolute names to check before serving `label`: the label itself and
/// the label under each of the host's own search domains (not the mesh name),
/// since a bare name a tool types is tried under those too. Pure.
pub fn shadow_queries(label: &str, search: &[String], mesh: Option<&str>) -> Vec<String> {
    let mut out = vec![canonical(label)];
    for d in search {
        let ours = mesh.is_some_and(|m| d == m || d.ends_with(&format!(".{m}")));
        if !ours {
            out.push(format!("{}.{d}", canonical(label)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfdf1, 0x1af7, 0xc30d, 1, 0, 0, 0, n)
    }

    /// The label is RFC 4648 base32 of the root's first 50 bits.
    #[test]
    fn the_mesh_label_is_base32_of_the_root() {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        assert_eq!(mesh_label(&root), "aerukz4jvp");
        assert_eq!(mesh_label(&[0u8; 32]), "aaaaaaaaaa");
        assert_eq!(mesh_label(&[0xff; 32]), "7777777777");
        // Only the first 50 bits count; a different mesh gets another label.
        let mut later = root;
        later[7] ^= 0x01;
        later[31] ^= 0xff;
        assert_eq!(mesh_label(&later), "aerukz4jvp");
        let mut other = root;
        other[0] ^= 0x80;
        assert_ne!(mesh_label(&other), "aerukz4jvp");
        assert_eq!(mesh_name_problem(&mesh_label(&root)), None);
    }

    /// Only names whose bare form resolves now are served: shadowed and
    /// ambiguous ones are left out, so an announcement never precedes them.
    #[test]
    fn served_names_skips_shadowed_and_ambiguous() {
        let z = zone(Some("homelab"), &[("dvps", 1), ("printer", 2), ("laptop", 3), ("laptop", 4)], &["printer"]);
        assert_eq!(z.served_names().into_iter().collect::<Vec<_>>(), vec!["dvps"]);
    }

    /// Both the label and the local mesh name resolve; the local mesh name never replaces it.
    #[test]
    fn the_local_name_resolves_alongside_the_label() {
        let z = zone(Some("aerukz4jvp"), &[("dvps", 1)], &[]).with_local_name(Some("lion"));
        for q in ["dvps.aerukz4jvp", "dvps.lion", "dvps.b.aerukz4jvp", "dvps.b.lion", "dvps"] {
            assert_eq!(z.resolve(q).map(|e| e.v6), Some(v6(1)), "{q}");
        }
        assert_eq!(z.apexes(), vec!["aerukz4jvp", "lion"]);
        // Under either apex we are the authority; elsewhere we refuse.
        assert_eq!(ask(&z, "nope.lion", TYPE_AAAA).rcode, NXDOMAIN);
        assert_eq!(ask(&z, "nope.aerukz4jvp", TYPE_AAAA).rcode, NXDOMAIN);
        assert_eq!(ask(&z, "dvps.other", TYPE_AAAA).rcode, REFUSED);
        // An invalid local mesh name, or the label again, adds nothing.
        assert_eq!(zone(Some("aerukz4jvp"), &[], &[]).with_local_name(Some("local")).apexes(), vec!["aerukz4jvp"]);
        assert_eq!(zone(Some("aerukz4jvp"), &[], &[]).with_local_name(Some("aerukz4jvp")).apexes(), vec!["aerukz4jvp"]);
    }

    /// Android's Builder gets the responder always, and `b.<mesh>` as its
    /// search domain only for a valid mesh name.
    #[test]
    fn the_vpn_builder_gets_the_responder_and_the_bare_domain() {
        assert_eq!(vpn_dns(Some("Lion.")), VpnDns { server: RESPONDER_V6, search: vec!["b.lion".into()] });
        assert_eq!(vpn_dns(None), VpnDns { server: RESPONDER_V6, search: vec![] });
        for bad in ["local", "a.b", "~.", "123"] {
            assert_eq!(vpn_dns(Some(bad)).search, Vec::<String>::new(), "{bad}");
        }
    }

    fn vpn_query_pkt(client: Ipv6Addr, sport: u16, dns: &[u8]) -> Vec<u8> {
        let ulen = 8 + dns.len();
        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&DNS_PORT.to_be_bytes());
        udp.extend_from_slice(&(ulen as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(dns);
        let ck = udp6_checksum(&client, &RESPONDER_V6, &udp);
        udp[6..8].copy_from_slice(&ck.to_be_bytes());
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0x60, 0, 0, 0]);
        pkt.extend_from_slice(&(ulen as u16).to_be_bytes());
        pkt.push(17);
        pkt.push(64);
        pkt.extend_from_slice(&client.octets());
        pkt.extend_from_slice(&RESPONDER_V6.octets());
        pkt.extend_from_slice(&udp);
        pkt
    }

    /// On the VPN path, mesh names are answered locally and everything else is
    /// forwarded to the phone's upstream DNS instead of being refused.
    #[test]
    fn the_vpn_responder_answers_mesh_names_and_forwards_the_rest() {
        let z = zone(Some("homelab"), &[("dvps", 1)], &["printer"]);
        let client: Ipv6Addr = "fdf1:1af7:c30d:1::99".parse().unwrap();
        let local = build_query(9, "dvps.homelab", TYPE_AAAA).unwrap();
        match vpn_query(&vpn_query_pkt(client, 40000, &local), &z).unwrap() {
            VpnQuery::Reply(pkt) => {
                assert_eq!(&pkt[8..24], &RESPONDER_V6.octets(), "reply comes from the responder");
                assert_eq!(&pkt[24..40], &client.octets(), "reply goes to the client");
                let ulen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
                let dns = &pkt[48..40 + ulen];
                let r = parse_response(dns).unwrap();
                assert_eq!(r.rcode, NOERROR);
                assert!(r.answers.contains(&Rdata::Aaaa(v6(1))));
            }
            VpnQuery::Forward { .. } => panic!("a mesh name must not leave the phone"),
        }
        let outside = build_query(10, "example.com", TYPE_A).unwrap();
        assert_eq!(
            vpn_query(&vpn_query_pkt(client, 40001, &outside), &z),
            Some(VpnQuery::Forward { client, sport: 40001, query: outside })
        );
        let shadowed = build_query(11, "printer", TYPE_A).unwrap();
        assert!(matches!(
            vpn_query(&vpn_query_pkt(client, 40002, &shadowed), &z),
            Some(VpnQuery::Forward { .. })
        ));
        let unknown_mesh = build_query(12, "nope.homelab", TYPE_A).unwrap();
        match vpn_query(&vpn_query_pkt(client, 40003, &unknown_mesh), &z).unwrap() {
            VpnQuery::Reply(pkt) => {
                let ulen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
                assert_eq!(parse_response(&pkt[48..40 + ulen]).unwrap().rcode, NXDOMAIN);
            }
            VpnQuery::Forward { .. } => panic!("an unknown name under the mesh apex is ours to deny"),
        }
    }

    fn zone(mesh: Option<&str>, names: &[(&str, u16)], shadowed: &[&str]) -> Zone {
        Zone::new(
            mesh,
            names.iter().map(|(n, a)| Entry { name: n.to_string(), v6: v6(*a), v4: Some(Ipv4Addr::new(198, 18, 0, *a as u8)) }),
            &shadowed.iter().map(|s| s.to_string()).collect(),
        )
    }

    fn ask(z: &Zone, name: &str, qtype: u16) -> Response {
        let q = build_query(7, name, qtype).unwrap();
        parse_response(&respond(&q, z).unwrap()).unwrap()
    }

    #[test]
    fn bare_and_mesh_names_resolve_to_the_one_device() {
        let z = zone(Some("homelab"), &[("dvps", 1), ("studio", 2)], &[]);
        for q in ["dvps", "DVPS", "dvps.homelab", "dvps.homelab.", "Dvps.HomeLab"] {
            assert_eq!(z.resolve(q).map(|e| e.v6), Some(v6(1)), "{q}");
        }
        assert_eq!(ask(&z, "dvps.homelab", TYPE_AAAA).answers, vec![Rdata::Aaaa(v6(1))]);
        assert_eq!(ask(&z, "dvps", TYPE_A).answers, vec![Rdata::A(Ipv4Addr::new(198, 18, 0, 1))]);
        assert_eq!(ask(&z, "studio.homelab", TYPE_AAAA).answers, vec![Rdata::Aaaa(v6(2))]);
    }

    /// A bare name the OS expanded with `b.<mesh>` is checked for shadowing;
    /// the full name never is, and no device can be named `b`.
    #[test]
    fn bare_names_arrive_under_the_bare_subzone() {
        let z = zone(Some("homelab"), &[("printer", 1), ("dvps", 2), ("b", 3)], &["printer"]);
        assert_eq!(z.resolve("dvps.b.homelab").map(|e| e.v6), Some(v6(2)));
        assert_eq!(z.lookup("printer.b.homelab"), Lookup::Shadowed);
        assert_eq!(z.resolve("printer.homelab").map(|e| e.v6), Some(v6(1)));
        let r = ask(&z, "printer.b.homelab", TYPE_A);
        assert_eq!((r.rcode, r.answers.len(), r.soa.as_deref()), (REFUSED, 0, None), "the host's printer wins: we never cache a refusal");
        assert_eq!(ask(&z, "dvps.b.homelab", TYPE_AAAA).answers, vec![Rdata::Aaaa(v6(2))]);
        assert_eq!(ask(&z, "b.homelab", TYPE_A).rcode, NOERROR);
        assert_eq!(z.lookup("b.homelab"), Lookup::Unknown, "no device is named b");
        assert_eq!(z.lookup("x.b.other"), Lookup::NotOurs);
        assert_eq!(z.lookup("x.c.homelab"), Lookup::Unknown, "service x of a device c: there is none");
        // Deeper names under our apex: ours, and absent.
        assert_eq!(ask(&z, "x.c.homelab", TYPE_A).rcode, NXDOMAIN);
        assert_eq!(ask(&z, "x.y.b.homelab", TYPE_A).rcode, NXDOMAIN);
        assert_eq!(shadow_queries("printer", &["lan".into(), "homelab".into(), "b.homelab".into()], Some("homelab")), vec!["printer", "printer.lan"]);
    }

    /// A withheld bare name (shadowed by the host or not checked/served yet)
    /// is refused in both its bare and search-expanded forms with no SOA, so
    /// the resolver never negative-caches it before the device name is served.
    #[test]
    fn a_withheld_bare_name_is_refused_without_negative_cache() {
        let shadowed = zone(Some("homelab"), &[("printer", 1)], &["printer"]);
        let pending = zone(Some("homelab"), &[], &[]);
        for (z, names) in [(&shadowed, ["printer", "printer.b.homelab"]), (&pending, ["peer", "peer.b.homelab"])] {
            for name in names {
                let r = ask(z, name, TYPE_AAAA);
                assert_eq!(r.rcode, REFUSED, "{name}");
                assert_eq!(r.soa, None, "{name} must carry no SOA");
                assert!(!r.authoritative && r.answers.is_empty(), "{name}");
            }
        }
        // Once the name is served, the next lookup succeeds at once.
        let served = zone(Some("homelab"), &[("printer", 1)], &[]);
        assert_eq!(ask(&served, "printer.b.homelab", TYPE_AAAA).answers, vec![Rdata::Aaaa(v6(1))]);
    }

    #[test]
    fn other_suffixes_are_not_ours() {
        let z = zone(Some("homelab"), &[("dvps", 1)], &[]);
        assert_eq!(z.lookup("dvps.mesh"), Lookup::NotOurs);
        assert_eq!(z.lookup("dvps.homelab.example"), Lookup::NotOurs);
        assert_eq!(ask(&z, "dvps.mesh", TYPE_AAAA).rcode, REFUSED);
        assert_eq!(ask(&z, "example.com", TYPE_A).rcode, REFUSED);
        // With no mesh name only bare names are ours.
        let z = zone(None, &[("dvps", 1)], &[]);
        assert_eq!(z.resolve("dvps").map(|e| e.v6), Some(v6(1)));
        assert_eq!(z.lookup("dvps.homelab"), Lookup::NotOurs);
    }

    #[test]
    fn a_shared_name_resolves_to_nothing() {
        let z = zone(Some("homelab"), &[("laptop", 1), ("laptop", 2), ("dvps", 3)], &[]);
        assert_eq!(z.lookup("laptop"), Lookup::Ambiguous);
        assert_eq!(z.lookup("laptop.homelab"), Lookup::Ambiguous);
        let r = ask(&z, "laptop.homelab", TYPE_AAAA);
        assert_eq!((r.rcode, r.answers.len()), (NXDOMAIN, 0));
        // Bare: not ours to deny.
        assert_eq!(ask(&z, "laptop", TYPE_AAAA).rcode, REFUSED);
        // The same device under two links is one device.
        let z = zone(Some("homelab"), &[("dvps", 1), ("dvps", 1)], &[]);
        assert!(z.resolve("dvps").is_some());
        assert_eq!(zone(Some("homelab"), &[("laptop", 1), ("laptop", 2)], &[]).unserved(), vec![("laptop".to_string(), "more than one device or service has this name")]);
    }

    #[test]
    fn host_names_and_shadowed_names_are_never_served() {
        let z = zone(Some("homelab"), &[("localhost", 1), ("printer", 2), ("dvps", 3), ("1234", 4)], &["printer"]);
        assert_eq!(z.lookup("localhost"), Lookup::Unknown);
        assert_eq!(z.lookup("localhost.homelab"), Lookup::Unknown);
        assert_eq!(z.lookup("printer"), Lookup::Shadowed);
        assert_eq!(z.lookup("PRINTER."), Lookup::Shadowed);
        // The qualified form cannot shadow anything: it is ours.
        assert_eq!(z.resolve("printer.homelab").map(|e| e.v6), Some(v6(2)));
        assert_eq!(z.lookup("1234"), Lookup::Unknown);
        assert_eq!(ask(&z, "printer", TYPE_A).rcode, REFUSED);
        assert_eq!(ask(&z, "printer.homelab", TYPE_A).answers.len(), 1);
        assert_eq!(ask(&z, "localhost", TYPE_A).rcode, REFUSED);
        assert!(z.resolve("dvps").is_some());
    }

    #[test]
    fn mesh_name_rules() {
        assert_eq!(mesh_name_problem("home-lab"), None);
        assert_eq!(mesh_name_problem("Alice"), None);
        for bad in ["", "a.b", "local", "localhost", "arpa", "onion", "-x", "x-", "123", "a b", "home", "alt", "internal", "~.", "a\"b", "com.example"] {
            assert!(mesh_name_problem(bad).is_some(), "{bad}");
        }
        // An unusable mesh name serves bare names only.
        let z = zone(Some("local"), &[("dvps", 1)], &[]);
        assert_eq!(z.mesh(), None);
        assert!(z.resolve("dvps").is_some());
        assert_eq!(z.lookup("dvps.local"), Lookup::NotOurs);
    }

    #[test]
    fn apex_answers_soa_and_negatives_carry_it() {
        let z = zone(Some("lab"), &[("dvps", 1)], &[]);
        let r = ask(&z, "lab", TYPE_SOA);
        assert_eq!(r.answers, vec![Rdata::Soa("lab".into())]);
        let r = ask(&z, "nope.lab", TYPE_A);
        assert_eq!((r.rcode, r.soa.as_deref()), (NXDOMAIN, Some("lab")));
        // A v6-only device: NODATA for A, not NXDOMAIN.
        let z = Zone::new(Some("lab"), [Entry { name: "v6only".into(), v6: v6(9), v4: None }], &BTreeSet::new());
        let r = ask(&z, "v6only.lab", TYPE_A);
        assert_eq!((r.rcode, r.answers.len(), r.soa.as_deref()), (NOERROR, 0, Some("lab")));
    }

    #[test]
    fn hostile_messages_never_panic_and_never_answer_a_response() {
        let z = zone(Some("homelab"), &[("dvps", 1)], &[]);
        let q = build_query(1, "dvps.homelab", TYPE_AAAA).unwrap();
        for cut in 0..q.len() {
            if let Some(r) = respond(&q[..cut], &z) {
                assert_eq!(parse_response(&r).unwrap().answers.len(), 0, "truncation {cut} answered");
            }
        }
        let mut rng = 0x2545F4914F6CDD1Du64;
        for _ in 0..20_000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let len = (rng % 64) as usize;
            let bytes: Vec<u8> = (0..len).map(|i| (rng >> (i % 8 * 8)) as u8).collect();
            let _ = respond(&bytes, &z);
            let mut m = q.clone();
            let at = (rng as usize) % m.len();
            m[at] = (rng >> 32) as u8;
            let _ = respond(&m, &z);
        }
        // Pointer loops.
        let mut looped = q[..12].to_vec();
        looped.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1]);
        assert_eq!(parse_response(&respond(&looped, &z).unwrap()).unwrap().rcode, FORMERR);
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert_eq!(respond(&resp, &z), None);
    }

    #[test]
    fn udp_reply_swaps_addresses_and_checksums() {
        let z = zone(Some("homelab"), &[("dvps", 1)], &[]);
        let dns = build_query(9, "dvps.homelab", TYPE_AAAA).unwrap();
        let client = v6(77);
        let mut udp = Vec::new();
        udp.extend_from_slice(&5353u16.to_be_bytes());
        udp.extend_from_slice(&DNS_PORT.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&dns);
        let mut pkt = vec![0x60, 0, 0, 0];
        pkt.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&[17, 64]);
        pkt.extend_from_slice(&client.octets());
        pkt.extend_from_slice(&RESPONDER_V6.octets());
        pkt.extend_from_slice(&udp);
        let reply = udp6_reply(&pkt, &z).expect("a reply");
        assert_eq!(&reply[8..24], &RESPONDER_V6.octets());
        assert_eq!(&reply[24..40], &client.octets());
        let rudp = &reply[40..];
        assert_eq!(u16::from_be_bytes([rudp[2], rudp[3]]), 5353);
        // A UDP checksum verifies when the sum over the pseudo-header and the
        // datagram, checksum included, folds to all ones.
        let mut acc = sum16(0, &RESPONDER_V6.octets());
        acc = sum16(acc, &client.octets());
        acc = sum16(acc, &(rudp.len() as u32).to_be_bytes());
        acc = sum16(acc, &[0, 0, 0, 17]);
        assert_eq!(fold(sum16(acc, rudp)), 0xFFFF);
        assert_eq!(parse_response(&rudp[8..]).unwrap().answers, vec![Rdata::Aaaa(v6(1))]);
        // Not to the responder: not ours.
        let mut other = pkt.clone();
        other[39] = 0x54;
        assert_eq!(udp6_reply(&other, &z), None);
    }

    #[test]
    fn hosts_file_names_cover_every_line() {
        let text = "127.0.0.1 localhost\n10.0.0.5 printer printer.lan # office\n# BEGIN tunlion-mesh (managed by tunlion; edits here are overwritten)\nfdf1:1af7:c30d::1 dvps.mesh\n# END tunlion-mesh\n::1 ip6-localhost\n";
        let names = hosts_file_names(text);
        assert!(names.contains("printer") && names.contains("printer.lan") && names.contains("localhost"));
        assert!(!names.contains("office"));
        // Lines after an unterminated old block still count.
        let names = hosts_file_names("# BEGIN tunlion-mesh x\n10.0.0.9 nas\n");
        assert!(names.contains("nas"));
    }

    #[test]
    fn a_mesh_name_never_captures_a_host_domain() {
        let doms: Vec<String> = ["corp.example", "lan", "~office.lan", "eu.internal.cloudapp.net"].iter().map(|s| s.to_string()).collect();
        assert_eq!(domain_taken("lan", &doms), Some("lan"));
        assert_eq!(domain_taken("LAN", &doms), Some("lan"));
        assert_eq!(domain_taken("example", &doms), Some("corp.example"));
        assert_eq!(domain_taken("net", &doms), Some("eu.internal.cloudapp.net"));
        assert_eq!(domain_taken("meshlab", &doms), None);
        assert_eq!(domain_taken("ple", &doms), None, "a suffix that is not a whole label is not taken");
        let rows: Vec<(i32, String, bool)> = [(0, "corp.example", false), (2, "lan", false), (2, "office.lan", true), (2, ".", true), (6, "meshlab", true)]
            .iter()
            .map(|(i, d, r)| (*i, d.to_string(), *r))
            .collect();
        assert_eq!(resolved_domains(&rows, 6), vec!["corp.example", "lan", "office.lan"]);
        assert_eq!(fold_verdicts(&[Upstream::Absent, Upstream::Resolves]), Upstream::Resolves);
        assert_eq!(fold_verdicts(&[Upstream::Absent, Upstream::Absent]), Upstream::Absent);
        assert_eq!(fold_verdicts(&[Upstream::Absent, Upstream::Unknown]), Upstream::Unknown);
        assert_eq!(fold_verdicts(&[]), Upstream::Unknown);
    }

    /// The largest answer (a 255-byte NXDOMAIN name plus the SOA) fits a
    /// 512-byte UDP reply, so no truncation handling is needed.
    #[test]
    fn every_answer_fits_plain_udp() {
        let z = zone(Some("lab"), &[("dvps", 1)], &[]);
        let long = format!("{}.lab", vec!["a".repeat(61); 4].join("."));
        let q = build_query(1, &long, TYPE_AAAA).unwrap();
        let r = respond(&q, &z).unwrap();
        assert!(r.len() <= 512, "{}", r.len());
        // Labels we could never issue are not ours.
        assert_eq!(ask(&z, "dvps_x.lab", TYPE_AAAA).rcode, REFUSED);
    }

    #[test]
    fn upstream_checks() {
        let resolves = Response { id: 1, rcode: NOERROR, authoritative: false, answers: vec![Rdata::A(Ipv4Addr::LOCALHOST)], soa: None };
        let nx = Response { id: 1, rcode: NXDOMAIN, authoritative: false, answers: vec![], soa: None };
        let fail = Response { id: 1, rcode: 2, authoritative: false, answers: vec![], soa: None };
        assert_eq!(upstream_verdict(&[Some(nx.clone()), Some(resolves)]), Upstream::Resolves);
        assert_eq!(upstream_verdict(&[Some(nx.clone()), Some(nx.clone())]), Upstream::Absent);
        assert_eq!(upstream_verdict(&[Some(nx.clone()), None]), Upstream::Unknown);
        assert_eq!(upstream_verdict(&[Some(fail)]), Upstream::Unknown);
        assert_eq!(upstream_verdict(&[]), Upstream::Unknown);
        let (servers, search) = resolv_conf("nameserver 1.1.1.1\nnameserver fe80::1%eth0\nsearch corp.example lab\n# x\n");
        assert_eq!(servers.len(), 2);
        assert_eq!(search, vec!["corp.example", "lab"]);
        assert_eq!(shadow_queries("Printer", &search, Some("lab")), vec!["printer", "printer.corp.example"]);
    }

    fn svc(name: &str, dev: u16, port: u16) -> Svc {
        Svc { name: name.into(), device: v6(dev), port, bare: true }
    }

    /// A service answers bare when it alone has the name, and always as
    /// `<service>.<device>` in every form the OS or tunlion asks it.
    #[test]
    fn a_service_resolves_bare_and_under_its_device() {
        let z = zone(Some("aerukz4jvp"), &[("home-nas", 1), ("mac", 2)], &[])
            .with_local_name(Some("lion"))
            .with_services([svc("jellyfin", 1, 8096)]);
        for q in [
            "jellyfin",
            "jellyfin.b.aerukz4jvp",
            "jellyfin.aerukz4jvp",
            "jellyfin.home-nas",
            "jellyfin.home-nas.aerukz4jvp",
            "jellyfin.home-nas.b.aerukz4jvp",
            "Jellyfin.Home-Nas.lion.",
        ] {
            match z.lookup(q) {
                Lookup::Service(e, s) => assert_eq!((e.v6, s.port), (v6(1), 8096), "{q}"),
                other => panic!("{q}: {other:?}"),
            }
        }
        assert_eq!(z.lookup("jellyfin.mac.aerukz4jvp"), Lookup::Unknown, "mac does not serve it");
        // On the wire: the device's addresses.
        let r = ask(&z, "jellyfin.b.aerukz4jvp", TYPE_AAAA);
        assert_eq!(r.rcode, NOERROR);
    }

    /// Two devices serving one name: the bare name resolves to nothing (the
    /// device rule), each stays reachable as `<service>.<device>`. A device
    /// and a service sharing a name clash the same way.
    #[test]
    fn a_clash_resolves_bare_to_nothing() {
        let z = zone(Some("m"), &[("home-nas", 1), ("pop", 2)], &[])
            .with_services([svc("jellyfin", 1, 8096), svc("jellyfin", 2, 8096)]);
        assert_eq!(z.lookup("jellyfin"), Lookup::Ambiguous);
        assert!(matches!(z.lookup("jellyfin.home-nas"), Lookup::Service(e, _) if e.v6 == v6(1)));
        assert!(matches!(z.lookup("jellyfin.pop.m"), Lookup::Service(e, _) if e.v6 == v6(2)));
        let names: Vec<String> = z.service_names().into_iter().map(|(n, _, _)| n).collect();
        assert_eq!(names, vec!["jellyfin.home-nas", "jellyfin.pop"]);

        // A device's name is the device's: a service never makes it ambiguous.
        let z = zone(Some("m"), &[("grafana", 1), ("pop", 2)], &[]).with_services([svc("grafana", 2, 3000)]);
        assert!(matches!(z.lookup("grafana"), Lookup::Found(e) if e.v6 == v6(1)));
        assert!(matches!(z.lookup("grafana.pop"), Lookup::Service(..)));
    }

    /// A bare service name the host resolves elsewhere is not served bare.
    #[test]
    fn a_shadowed_service_name_is_not_served_bare() {
        let z = zone(Some("m"), &[("nas", 1)], &["web"]).with_services([svc("web", 1, 80)]);
        assert_eq!(z.lookup("web"), Lookup::Shadowed);
        assert!(matches!(z.lookup("web.m"), Lookup::Service(..)), "ours under the mesh name");
        assert!(matches!(z.lookup("web.nas"), Lookup::Service(..)));
        assert!(z.bare_candidates().contains("web"), "the host check asks about it");
    }

    /// With no split DNS (Android), a two-label name that is not one of our
    /// services is forwarded, never denied.
    #[test]
    fn a_two_label_name_that_is_not_a_service_is_not_ours() {
        let z = zone(Some("m"), &[("nas", 1)], &[]).with_services([svc("web", 1, 80)]);
        assert_eq!(z.lookup("www.example"), Lookup::NotOurs);
        assert_eq!(z.lookup("web.example"), Lookup::NotOurs);
        assert!(matches!(z.lookup("web.nas"), Lookup::Service(..)));
    }

    /// A service of a device the zone does not hold is left out.
    #[test]
    fn a_service_of_an_unknown_device_is_left_out() {
        let z = zone(Some("m"), &[("nas", 1)], &[]).with_services([svc("web", 9, 80)]);
        assert_eq!(z.lookup("web"), Lookup::Unknown);
        assert!(z.service_names().is_empty());
    }

    /// This device's services resolve on it, but its name is not served as
    /// a device name here.
    #[test]
    fn this_devices_services_resolve_on_it() {
        let own = Entry { name: "home-nas".into(), v6: v6(7), v4: None };
        let z = zone(Some("m"), &[("mac", 2)], &[]).with_own(Some(own)).with_services([svc("jellyfin", 7, 8096)]);
        assert!(matches!(z.lookup("jellyfin"), Lookup::Service(e, _) if e.v6 == v6(7)));
        assert!(matches!(z.lookup("jellyfin.home-nas.m"), Lookup::Service(..)));
        assert_eq!(z.lookup("home-nas"), Lookup::Unknown);
    }

    /// A device that is not one of the owner's own takes no bare name here:
    /// its services answer only under this device's name for it, and it
    /// changes no bare name of the owner's devices or services.
    #[test]
    fn an_outsiders_service_changes_no_bare_name() {
        let outside = |name: &str, dev: u16| Svc { name: name.into(), device: v6(dev), port: 80, bare: false };
        let z = zone(Some("m"), &[("nas", 1), ("eve", 9)], &[])
            .with_services([svc("jellyfin", 1, 8096), outside("jellyfin", 9), outside("grafana", 9), outside("nas", 9)]);
        assert!(matches!(z.lookup("jellyfin"), Lookup::Service(e, _) if e.v6 == v6(1)), "the owner's jellyfin stays bare");
        assert_eq!(z.lookup("grafana"), Lookup::Unknown, "an outsider's service is not a bare name");
        assert!(matches!(z.lookup("nas"), Lookup::Found(e) if e.v6 == v6(1)), "nor does it make a device name ambiguous");
        assert!(matches!(z.lookup("grafana.eve.m"), Lookup::Service(e, _) if e.v6 == v6(9)), "qualified, it answers");
        assert!(z.service_names().iter().any(|(n, _, _)| n == "grafana.eve"));
    }

    /// On the wire a dotted name under none of our domains is never answered
    /// (a VPN with no split DNS sends every lookup here).
    #[test]
    fn the_wire_never_answers_a_dotted_name_outside_our_domains() {
        let z = zone(Some("m"), &[("com", 1)], &[]).with_services([svc("example", 1, 80)]);
        assert!(matches!(z.lookup("example.com"), Lookup::Service(..)), "typed to tunlion it means the service");
        assert_eq!(ask(&z, "example.com", TYPE_AAAA).rcode, REFUSED, "asked on the wire it is not ours");
        assert!(matches!(ask(&z, "example.com.m", TYPE_AAAA).rcode, NOERROR));
    }
}
