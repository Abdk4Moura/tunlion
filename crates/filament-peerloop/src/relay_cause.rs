//! Why a link rides the relay when the other device has a public address.
//!
//! A direct attempt that dialed the other device's public address and got no
//! direct connection back, with no refusal from it, most likely met a
//! firewall that drops incoming UDP: the other device is reachable at that
//! address, just not on the port direct connections use. That is the one
//! relay fallback whose cause can be named; [`relay_cause`] decides it, and
//! the host says it in a plain sentence (`HostServices::relay_cause_line`,
//! worded in the CLI's render.rs).

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// The other device's public address this end dialed for a direct
/// connection, and whether that address is on the device's own interface
/// (a host with a public IP, where its firewall decides) or the public side
/// of a NAT in front of it (where the server saw it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCause {
    pub addr: SocketAddr,
    pub on_interface: bool,
    /// The port is the other device's fixed direct port (its offer said
    /// `port_fixed`), so a firewall rule for it holds across restarts; false
    /// when it fell back to a random port or did not say.
    #[serde(default)]
    pub port_fixed: bool,
}

/// The public address of the other device a fallback would name: a public
/// candidate on its own interface first, else the public address the server
/// saw it at (`server_public` of its transport-offer). IPv4 only: a direct
/// endpoint is an IPv4 socket (`direct::bind_endpoint`), so an IPv6
/// candidate is never dialed and can never be said to have gone unanswered.
/// `port_fixed` is what the offer said of its port. Pure.
pub fn peer_public(peer_cands: &[String], server_public: Option<&str>, port_fixed: bool) -> Option<RelayCause> {
    let dialable = |a: &SocketAddr| a.is_ipv4() && is_public(a.ip());
    let own = peer_cands
        .iter()
        .filter_map(|c| c.parse::<SocketAddr>().ok())
        .find(dialable)
        .map(|addr| RelayCause { addr, on_interface: true, port_fixed });
    own.or_else(|| {
        server_public
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(dialable)
            .map(|addr| RelayCause { addr, on_interface: false, port_fixed })
    })
}

/// What a transport-offer says of its port: `true` only when it carries
/// `"port_fixed": true` (the sender's fixed direct port, not a fallback). An
/// older build says nothing, read as not fixed. Pure.
pub fn offer_port_fixed(offer: &serde_json::Value) -> bool {
    offer["port_fixed"].as_bool() == Some(true)
}

/// THE decision: the cause of a relay fallback, when the other device has a
/// public address (`public`, from [`peer_public`]), this end dialed it and
/// heard nothing back for long enough (`dialed`: the race says so only then,
/// `direct::no_answer`), no direct connection came up
/// (`direct_won` false) and the other device refused none (`refused` false:
/// a refusal is an answer, with its own sentence). Else `None`, and the
/// fallback names no cause. Pure.
pub fn relay_cause(public: Option<RelayCause>, dialed: bool, direct_won: bool, refused: bool) -> Option<RelayCause> {
    public.filter(|_| dialed && !direct_won && !refused)
}

/// A globally routable unicast address: not private, shared (CGNAT),
/// loopback, link-local, unique-local, documentation or multicast. Pure.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            let documentation = matches!((o[0], o[1], o[2]), (192, 0, 2) | (198, 51, 100) | (203, 0, 113));
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || cgnat
                || documentation
                || o[0] == 0)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // Global unicast is 2000::/3; 2001:db8::/32 is documentation.
            (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cands(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_public_address_on_the_peer_is_named_first() {
        let c = cands(&["10.0.0.4:47822", "46.62.187.220:47822", "127.0.0.1:47822"]);
        let p = peer_public(&c, Some("46.62.187.221:47822"), true).unwrap();
        assert_eq!(p, RelayCause { addr: "46.62.187.220:47822".parse().unwrap(), on_interface: true, port_fixed: true });
    }

    #[test]
    fn behind_a_nat_the_server_seen_address_is_named() {
        let c = cands(&["192.168.1.20:47822", "100.70.1.2:47822"]);
        let p = peer_public(&c, Some("102.89.84.102:47822"), true).unwrap();
        assert_eq!(p, RelayCause { addr: "102.89.84.102:47822".parse().unwrap(), on_interface: false, port_fixed: true });
        assert_eq!(peer_public(&c, None, true), None, "private and CGNAT addresses are never public");
        assert_eq!(peer_public(&c, Some("10.1.1.1:47822"), true), None);
    }

    #[test]
    fn an_ipv6_candidate_is_never_named() {
        let c = cands(&["[2a01:4f9:c012::1]:47822", "192.168.1.2:47822"]);
        assert_eq!(peer_public(&c, None, true), None, "a direct endpoint is IPv4: never dialed over IPv6");
        assert_eq!(peer_public(&c, Some("[2a01:4f9:c012::2]:47822"), true), None);
        let c = cands(&["[2a01:4f9:c012::1]:47822", "46.62.187.220:47822"]);
        assert_eq!(peer_public(&c, None, false).unwrap().addr, "46.62.187.220:47822".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn the_offer_says_whether_its_port_is_fixed() {
        assert!(offer_port_fixed(&serde_json::json!({"type": "transport-offer", "port_fixed": true})));
        assert!(!offer_port_fixed(&serde_json::json!({"type": "transport-offer"})), "an older build says nothing");
        assert!(!offer_port_fixed(&serde_json::json!({"port_fixed": "yes"})));
    }

    #[test]
    fn the_cause_is_named_only_for_a_dialed_address_that_never_connected() {
        let p = Some(RelayCause { addr: "46.62.187.220:47822".parse().unwrap(), on_interface: true, port_fixed: true });
        assert_eq!(relay_cause(p, true, false, false), p);
        assert_eq!(relay_cause(p, false, false, false), None, "never dialed: no cause");
        assert_eq!(relay_cause(p, true, true, false), None, "a direct link came up");
        assert_eq!(relay_cause(p, true, false, true), None, "a refusal is an answer");
        assert_eq!(relay_cause(None, true, false, false), None, "no public address");
    }

    #[test]
    fn public_means_globally_routable() {
        for ip in ["46.62.187.220", "8.8.8.8", "2a01:4f9:c012::1", "::ffff:46.62.187.220"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "203.0.113.5", "fd00::1", "fe80::1", "::1", "2001:db8::1", "0.0.0.0"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
