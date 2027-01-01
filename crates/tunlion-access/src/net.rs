//! Address prefixes and the addresses nothing is ever routed to.

use std::net::IpAddr;
use std::str::FromStr;

/// An address prefix such as `192.168.1.0/24` or `fd7a:115c:a1e0::/48`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

/// The least owner-credential rank that may make a device use another as its
/// exit node: a passkey, Touch ID or the recovery phrase, never the rank-1
/// owner key held in a file (REQ-EXIT). The one threshold: the engine's
/// answer rule (`requests::min_rank`), the ceremony and the device that
/// installs the route read it here.
pub const EXIT_MIN_RANK: u8 = 2;

/// The least owner-credential rank a route grant through `p` must be signed
/// at for the receiver to install it: [`EXIT_MIN_RANK`] for an exit, any
/// owner rank (1) otherwise. THE rank rule: the route decision, and the
/// overlay admission a route grant gives (`Engine::route_relates`), read it.
pub fn min_route_rank(p: &Prefix) -> u8 {
    if p.is_exit() {
        EXIT_MIN_RANK
    } else {
        1
    }
}

/// Does a route grant through `grant` let the receiver install `prefix`: the
/// whole of `prefix` inside it, and an exit grant installs the exit alone (it
/// carries the internet and nothing behind the router, so a subnet inside it
/// needs a grant that names that subnet). `prefix.addr` is its network address.
pub fn grant_installs(grant: &Prefix, prefix: &Prefix) -> bool {
    grant.len <= prefix.len && grant.contains(prefix.addr) && (!grant.is_exit() || prefix.is_exit())
}

/// The private IPv4 ranges an exit route never carries, on every platform:
/// the client keeps them off its exit routes (`exit_route::carve_outs`) and
/// the router refuses them under an exit grant (`Engine::verb_matches`). An
/// exit node is for reaching the internet; a network behind the router is
/// reached only through a subnet grant that names it.
pub const PRIVATE_V4: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

/// What an exit grant never carries to, both families: [`PRIVATE_V4`], IPv6
/// unique-local (`fc00::/7`) and link-local (both families). THE list; the
/// router adds its own subnets.
pub fn private_prefixes() -> [Prefix; 6] {
    [p(PRIVATE_V4[0]), p(PRIVATE_V4[1]), p(PRIVATE_V4[2]), p("fc00::/7"), p("169.254.0.0/16"), p("fe80::/10")]
}

/// Whether a prefix of length `len` is an exit: the whole of one address
/// family (`0.0.0.0/0`, `::/0`), every destination routed away. THE exit
/// rule; [`Prefix::is_exit`] and every crate that holds a prefix in another
/// type call it.
pub fn is_exit_len(len: u8) -> bool {
    len == 0
}

impl Prefix {
    pub fn new(addr: IpAddr, len: u8) -> Option<Prefix> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (len <= max).then_some(Prefix { addr, len })
    }

    /// An exit ([`is_exit_len`]).
    pub fn is_exit(&self) -> bool {
        is_exit_len(self.len)
    }

    /// Family-aware: an IPv4 address is never inside an IPv6 prefix.
    pub fn contains(&self, a: IpAddr) -> bool {
        match (self.addr, a) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.len == 0 { 0 } else { u32::MAX << (32 - self.len) };
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.len == 0 { 0 } else { u128::MAX << (128 - self.len) };
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }

    /// The all-ones host address of an IPv4 subnet (its broadcast). `None` for
    /// IPv6, which has no broadcast.
    pub fn broadcast(&self) -> Option<IpAddr> {
        match self.addr {
            IpAddr::V4(n) => {
                let host = u32::MAX.checked_shr(u32::from(self.len)).unwrap_or(0);
                Some(IpAddr::V4((u32::from(n) | host).into()))
            }
            IpAddr::V6(_) => None,
        }
    }
}

impl FromStr for Prefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Prefix, String> {
        let (a, l) = s.split_once('/').ok_or_else(|| format!("not a prefix: {s}"))?;
        let addr: IpAddr = a.parse().map_err(|_| format!("bad address in {s}"))?;
        let len: u8 = l.parse().map_err(|_| format!("bad length in {s}"))?;
        Prefix::new(addr, len).ok_or_else(|| format!("length out of range in {s}"))
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

fn p(s: &str) -> Prefix {
    s.parse().expect("built-in prefix")
}

/// Loopback, the unspecified address, link-local, multicast and the limited
/// broadcast, both families. With the overlay ranges, our own addresses and
/// our subnets' broadcasts, these are never a route destination, so routing
/// cannot reach anything the port rules would refuse (a dial to the
/// unspecified address lands on this host).
pub fn special_prefixes() -> [Prefix; 9] {
    [
        p("127.0.0.0/8"),
        p("::1/128"),
        p("0.0.0.0/32"),
        p("::/128"),
        p("169.254.0.0/16"),
        p("fe80::/10"),
        p("224.0.0.0/4"),
        p("ff00::/8"),
        p("255.255.255.255/32"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_family_aware_and_handle_the_edges() {
        let v4: Prefix = "192.168.1.0/24".parse().unwrap();
        assert!(v4.contains("192.168.1.200".parse().unwrap()));
        assert!(!v4.contains("192.168.2.1".parse().unwrap()));
        assert!(!v4.contains("::ffff:192.168.1.1".parse().unwrap()));
        let all: Prefix = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        assert!(!all.contains("2001:db8::1".parse().unwrap()));
        let all6: Prefix = "::/0".parse().unwrap();
        assert!(all6.contains("2001:db8::1".parse().unwrap()));
        assert_eq!(v4.broadcast(), Some("192.168.1.255".parse().unwrap()));
        assert_eq!("172.17.0.0/16".parse::<Prefix>().unwrap().broadcast(), Some("172.17.255.255".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Prefix>().is_err());
        assert!("fd00::/129".parse::<Prefix>().is_err());
    }

    #[test]
    fn the_unspecified_addresses_are_never_routed() {
        let special = special_prefixes();
        for a in ["0.0.0.0", "::", "127.0.0.1", "::1"] {
            let a: IpAddr = a.parse().unwrap();
            assert!(special.iter().any(|p| p.contains(a)), "{a}");
        }
        for a in ["0.0.0.1", "::2", "8.8.8.8"] {
            let a: IpAddr = a.parse().unwrap();
            assert!(!special.iter().any(|p| p.contains(a)), "{a}");
        }
    }
}
