//! What an enrolled client may reach through this device: the one function that decides it.

use std::net::IpAddr;

use tunlion_access::{Engine, Prefix};

use super::capsule;

/// The prefixes `router` serves that `client` may route through it, in the engine's order. The
/// engine decides ([`Engine::client_routes`], the same rule the gate asks per packet, an exit
/// needing a rank-2 owner key): this function only asks. A client the engine does not know, a cut or
/// frozen one, or one outside the mesh gets nothing.
///
/// Only IPv6 prefixes are carried: the client holds one IPv6 overlay address and the gate admits no
/// other source, so an IPv4 packet from it is dropped. A granted IPv4 route is not advertised until
/// the client is assigned an IPv4 address too (docs/design/masque-connect-ip.md 17.1).
pub fn reachable(engine: &Engine<'_>, router: &str, client: &str) -> Vec<Prefix> {
    engine.client_routes(router, client).into_iter().filter(|p| p.addr.is_ipv6()).collect()
}

/// What ROUTE_ADVERTISEMENT carries: this device's own address for the client and each reachable
/// prefix as an address range, v4 before v6, ascending, no repeats (RFC 9484 section 4.8). Format
/// only; which prefixes appear is [`reachable`]'s decision.
pub fn ranges(own: IpAddr, prefixes: &[Prefix]) -> Vec<capsule::Range> {
    let mut v: Vec<(IpAddr, IpAddr)> = std::iter::once((own, own)).chain(prefixes.iter().map(prefix_range)).collect();
    v.sort_by_key(|(start, _)| (start.is_ipv6(), *start));
    v.dedup();
    v.into_iter().map(|(start, end)| capsule::Range { start, end, proto: 0 }).collect()
}

fn prefix_range(p: &Prefix) -> (IpAddr, IpAddr) {
    match p.addr {
        IpAddr::V4(a) => {
            let host = u32::MAX.checked_shr(u32::from(p.len)).unwrap_or(0);
            let net = u32::from(a) & !host;
            (IpAddr::V4(net.into()), IpAddr::V4((net | host).into()))
        }
        IpAddr::V6(a) => {
            let host = u128::MAX.checked_shr(u32::from(p.len)).unwrap_or(0);
            let net = u128::from(a) & !host;
            (IpAddr::V6(net.into()), IpAddr::V6((net | host).into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tunlion_access::{Grant, GrantVerb, Grantee, Object, Signer, Target, World, FOREVER};

    /// Phrase `p` (rank 3) owns router `r` and enrols client `c`. `routes` are granted to the client
    /// by the phrase; `r` serves them (the grants name `r` as target).
    fn objects(routes: &[&str]) -> Vec<Object> {
        let p = Signer::Credential("p".into());
        let mut o = vec![
            Object::Genesis { cred: "p".into(), rank: 3, held_on: None },
            Object::Mesh { until: FOREVER, signer: p.clone() },
            Object::Enrol { device: "r".into(), until: FOREVER, signer: p.clone() },
            Object::ClientEnrol { key: "c".into(), until: FOREVER, signer: p.clone() },
        ];
        for r in routes {
            o.push(Object::Grant(Grant {
                from: Grantee::Device("c".into()),
                verb: GrantVerb::Route(r.parse().unwrap()),
                target: Target::Device("r".into()),
                until: FOREVER,
                intro: None,
                accounts: None,
                signer: p.clone(),
            }));
        }
        o
    }

    fn asked(objs: &[Object], client: &str) -> Vec<String> {
        let (local, world) = (BTreeMap::new(), World {
            own_mesh: "m".into(),
            device_groups: Default::default(),
            names: Default::default(),
            group_names: Default::default(),
            listening: Default::default(),
            interfaces: Default::default(),
            overlays: Vec::new(),
            seen: Default::default(),
            me: None,
            departure_window: 0,
            first_sight: Default::default(),
            window: 0,
        });
        let e = Engine::new(objs, &local, &world, 5);
        reachable(&e, "r", client).iter().map(|p| p.to_string()).collect()
    }

    /// The client reaches what a grant names and nothing else; a client nobody enrolled reaches nothing.
    #[test]
    fn a_client_reaches_its_granted_prefixes_and_an_unenrolled_key_none() {
        let objs = objects(&["2001:db8:9::/64", "fd10::/16", "192.168.1.0/24"]);
        let mut got = asked(&objs, "c");
        got.sort();
        assert_eq!(got, ["2001:db8:9::/64", "fd10::/16"], "IPv4 is granted but not carried");
        assert!(asked(&objs, "stranger").is_empty());
        assert!(asked(&objects(&[]), "c").is_empty(), "no grant, no route");
    }

    /// An exit to a client is the owner's, at a rank that may approve one: the phrase's is advertised,
    /// the router's own signature is not (a client has no other check of its own).
    #[test]
    fn an_exit_is_advertised_only_when_an_owner_key_of_rank_two_or_more_signed_it() {
        let mut objs = objects(&["::/0"]);
        assert_eq!(asked(&objs, "c"), ["::/0"]);
        for o in &mut objs {
            if let Object::Grant(g) = o {
                g.signer = Signer::Device("r".into());
            }
        }
        assert!(asked(&objs, "c").is_empty(), "the router's own signature opens no exit for a client");
    }

    /// An exit is the whole space: v4 and v6 each as one range, after the device's own address.
    #[test]
    fn ranges_are_sorted_v4_first_and_an_exit_is_the_whole_space() {
        let own: IpAddr = "fd00::1".parse().unwrap();
        let ps: Vec<Prefix> = ["::/0", "0.0.0.0/0", "192.168.1.0/24"].iter().map(|p| p.parse().unwrap()).collect();
        let got: Vec<String> = ranges(own, &ps).iter().map(|r| format!("{}-{}", r.start, r.end)).collect();
        assert_eq!(
            got,
            ["0.0.0.0-255.255.255.255", "192.168.1.0-192.168.1.255", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fd00::1-fd00::1"]
        );
    }
}
