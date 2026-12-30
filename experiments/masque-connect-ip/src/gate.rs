//! The leaf link's packet decision: tunlion_access::filter::check, called the way
//! l3/gate.rs calls it, with a small rule table standing in for Engine::decide.
//! Pure: no I/O, no clock. The product wires `route_ok` and `port_ok` to the
//! engine; here they read `Rules`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use tunlion_access::filter::{self, Conntrack, Drop, Own};
use tunlion_access::{packet, Prefix};

pub type Key = [u8; 32];

#[derive(Default, Clone, Debug)]
pub struct ClientRules {
    /// `Route(prefix)` grants.
    pub routes: BTreeSet<Prefix>,
    /// `Connect` grants to a port of this device.
    pub ports: BTreeSet<u16>,
    /// TEST ONLY: ranges advertised with no grant, to prove the filter does not
    /// rely on the client honouring the advertisement.
    pub lies: BTreeSet<Prefix>,
}

#[derive(Default, Debug)]
pub struct Rules {
    /// Enrolled clients. A key not here has no CONNECT-IP session at all.
    pub clients: HashMap<Key, ClientRules>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Passed the filter; carries the packet's destination.
    Pass,
    Drop(&'static str),
}

fn reason(d: Drop) -> &'static str {
    match d {
        Drop::Source => "source",
        Drop::Port => "port",
        Drop::Overlay => "overlay",
        Drop::Route => "route",
        Drop::Unrelated => "unrelated",
        Drop::Malformed => "malformed",
    }
}

/// One inbound packet from a client whose assigned address is `assigned`.
pub fn inbound(key: &Key, assigned: IpAddr, own: &Own, rules: &Rules, ct: &Conntrack<Key>, now: u64, pkt: &[u8]) -> Verdict {
    let Ok(p) = packet::parse(pkt) else { return Verdict::Drop("malformed") };
    let Some(c) = rules.clients.get(key) else { return Verdict::Drop("not_enrolled") };
    // The address is the key: a packet from any other source is not this client's.
    if p.src != assigned {
        return Verdict::Drop("source");
    }
    let port_ok = |port: u16, localhost: bool| !localhost && c.ports.contains(&port);
    let route_ok = |dst: IpAddr| c.routes.iter().any(|r| r.contains(dst));
    match filter::check(key, &[assigned], &p, ct, own, now, port_ok, route_ok) {
        Ok(()) => Verdict::Pass,
        Err(d) => Verdict::Drop(reason(d)),
    }
}

/// What ROUTE_ADVERTISEMENT carries for a client: its own server-side address
/// and the prefixes it holds `Route` grants for, sorted, as (start, end).
pub fn advertised(own_addr: IpAddr, c: &ClientRules) -> Vec<(IpAddr, IpAddr)> {
    let mut v = vec![(own_addr, own_addr)];
    for r in c.routes.iter().chain(c.lies.iter()) {
        v.push(prefix_range(r));
    }
    // RFC 9484 4.8: v4 before v6, ascending, no overlap.
    v.sort_by_key(|(s, _)| (s.is_ipv6(), *s));
    v.dedup();
    v
}

pub fn prefix_range(p: &Prefix) -> (IpAddr, IpAddr) {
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

fn csum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &b in *part {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The echo reply for an echo request packet, or None when it is not one.
pub fn echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    match pkt.first()? >> 4 {
        4 => {
            let ihl = usize::from(pkt[0] & 15) * 4;
            if pkt.len() < ihl + 8 || pkt[9] != 1 || pkt[ihl] != 8 {
                return None;
            }
            let mut r = pkt.to_vec();
            let (a, b) = (r[12..16].to_vec(), r[16..20].to_vec());
            r[12..16].copy_from_slice(&b);
            r[16..20].copy_from_slice(&a);
            r[8] = 64;
            r[10..12].fill(0);
            let h = csum(&[&r[..ihl]]);
            r[10..12].copy_from_slice(&h.to_be_bytes());
            r[ihl] = 0;
            r[ihl + 2..ihl + 4].fill(0);
            let c = csum(&[&r[ihl..]]);
            r[ihl + 2..ihl + 4].copy_from_slice(&c.to_be_bytes());
            Some(r)
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 58 || pkt[40] != 128 {
                return None;
            }
            let mut r = pkt.to_vec();
            let (a, b) = (r[8..24].to_vec(), r[24..40].to_vec());
            r[8..24].copy_from_slice(&b);
            r[24..40].copy_from_slice(&a);
            r[7] = 64;
            r[40] = 129;
            r[42..44].fill(0);
            let len = (r.len() - 40) as u32;
            let c = csum(&[&r[8..24], &r[24..40], &len.to_be_bytes(), &[0, 0, 0, 58], &r[40..]]);
            r[42..44].copy_from_slice(&c.to_be_bytes());
            Some(r)
        }
        _ => None,
    }
}

/// Counters, by name, for the `stats` and `wait` control commands.
#[derive(Default, Debug)]
pub struct Counters(pub BTreeMap<String, u64>);

impl Counters {
    pub fn bump(&mut self, k: &str) {
        *self.0.entry(k.to_string()).or_default() += 1;
    }
    pub fn get(&self, k: &str) -> u64 {
        self.0.get(k).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet::build;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    const K: Key = [7; 32];

    fn own() -> Own {
        Own { addrs: vec![ip("fdf1:1af7:c30d::1")], overlays: vec!["fdf1:1af7:c30d::/48".parse().unwrap()], relayed: vec![] }
    }
    fn rules(f: impl FnOnce(&mut ClientRules)) -> Rules {
        let mut c = ClientRules::default();
        f(&mut c);
        Rules { clients: HashMap::from([(K, c)]) }
    }
    fn run(r: &Rules, pkt: &[u8]) -> Verdict {
        inbound(&K, ip("fdf1:1af7:c30d::9"), &own(), r, &Conntrack::default(), 1, pkt)
    }

    #[test]
    fn a_ping_to_the_serving_device_passes_with_no_grant() {
        let r = rules(|_| {});
        assert_eq!(run(&r, &build::echo(ip("fdf1:1af7:c30d::9"), ip("fdf1:1af7:c30d::1"), 1, true)), Verdict::Pass);
    }

    #[test]
    fn a_routed_destination_needs_its_route_grant() {
        let pkt = build::echo(ip("fdf1:1af7:c30d::9"), ip("2001:db8:9::5"), 1, true);
        assert_eq!(run(&rules(|_| {}), &pkt), Verdict::Drop("route"));
        let r = rules(|c| {
            c.routes.insert("2001:db8:9::/64".parse().unwrap());
        });
        assert_eq!(run(&r, &pkt), Verdict::Pass);
    }

    #[test]
    fn a_port_needs_its_connect_grant_and_localhost_is_never_reached() {
        let tcp = build::tcp(ip("fdf1:1af7:c30d::9"), 4000, ip("fdf1:1af7:c30d::1"), 22);
        assert_eq!(run(&rules(|_| {}), &tcp), Verdict::Drop("port"));
        assert_eq!(run(&rules(|c| { c.ports.insert(22); }), &tcp), Verdict::Pass);
    }

    #[test]
    fn another_source_address_is_dropped_before_the_filter() {
        let pkt = build::echo(ip("fdf1:1af7:c30d::8"), ip("fdf1:1af7:c30d::1"), 1, true);
        assert_eq!(run(&rules(|_| {}), &pkt), Verdict::Drop("source"));
    }

    #[test]
    fn a_key_with_no_enrolment_and_a_malformed_packet_are_dropped() {
        let pkt = build::echo(ip("fdf1:1af7:c30d::9"), ip("fdf1:1af7:c30d::1"), 1, true);
        assert_eq!(run(&Rules::default(), &pkt), Verdict::Drop("not_enrolled"));
        assert_eq!(run(&rules(|_| {}), &[0x60, 0, 0]), Verdict::Drop("malformed"));
    }

    #[test]
    fn the_advertisement_is_the_own_address_and_the_granted_prefixes_only() {
        let c = ClientRules {
            routes: ["10.9.0.0/24".parse().unwrap(), "2001:db8:9::/64".parse().unwrap()].into(),
            ports: Default::default(),
            lies: Default::default(),
        };
        let a = advertised(ip("fdf1:1af7:c30d::1"), &c);
        assert_eq!(
            a,
            vec![
                (ip("10.9.0.0"), ip("10.9.0.255")),
                (ip("2001:db8:9::"), ip("2001:db8:9::ffff:ffff:ffff:ffff")),
                (ip("fdf1:1af7:c30d::1"), ip("fdf1:1af7:c30d::1")),
            ]
        );
        assert_eq!(advertised(ip("fdf1:1af7:c30d::1"), &ClientRules::default()).len(), 1, "no grant: the device's own address only");
    }

    #[test]
    fn echo_reply_has_valid_checksums_v4_and_v6() {
        // The checksum of a packet that includes its own checksum field folds to zero.
        let q4 = build::echo(ip("10.0.0.2"), ip("10.0.0.1"), 7, true);
        let r4 = echo_reply(&q4).unwrap();
        assert_eq!((r4[ihl(&r4)], csum(&[&r4[..20]]), csum(&[&r4[20..]])), (0, 0, 0));
        let q6 = build::echo(ip("fd00::2"), ip("fd00::1"), 7, true);
        let r6 = echo_reply(&q6).unwrap();
        let len = (r6.len() - 40) as u32;
        assert_eq!(csum(&[&r6[8..24], &r6[24..40], &len.to_be_bytes(), &[0, 0, 0, 58], &r6[40..]]), 0);
        assert_eq!(&r6[8..24], &q6[24..40]);
        assert!(echo_reply(&r6).is_none(), "a reply is not answered");
    }
    fn ihl(p: &[u8]) -> usize {
        usize::from(p[0] & 15) * 4
    }
}

#[cfg(test)]
mod cost {
    use super::*;
    use packet::build;
    use std::time::Instant;

    /// Per-packet cost of the pieces on the server's datagram path. Run with
    /// `cargo test --release cost -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn per_packet_cost() {
        const N: u32 = 2_000_000;
        let k: Key = [7; 32];
        let a: IpAddr = "fdf1:1af7:c30d::9".parse().unwrap();
        let own = Own { addrs: vec!["fdf1:1af7:c30d::1".parse().unwrap()], overlays: vec!["fdf1:1af7:c30d::/48".parse().unwrap()], relayed: vec![] };
        let mut c = ClientRules::default();
        c.ports.insert(9);
        let rules = Rules { clients: HashMap::from([(k, c)]) };
        let ct = Conntrack::default();
        let mut p = build::udp(a, 40000, "fdf1:1af7:c30d::1".parse().unwrap(), 9, &[0u8; 952]);
        p.truncate(1000);
        let t = Instant::now();
        let mut pass = 0;
        for _ in 0..N {
            if inbound(&k, a, &own, &rules, &ct, 1, std::hint::black_box(&p)) == Verdict::Pass {
                pass += 1;
            }
        }
        let filter_ns = t.elapsed().as_nanos() as f64 / N as f64;
        let t = Instant::now();
        let mut counters = Counters::default();
        for _ in 0..N {
            counters.bump("delivered");
        }
        let bump_ns = t.elapsed().as_nanos() as f64 / N as f64;
        let t = Instant::now();
        let mut x = 0u64;
        for _ in 0..N {
            x += crate::capsule::get_varint(std::hint::black_box(&[0u8, 0x60])).unwrap().0;
        }
        let varint_ns = t.elapsed().as_nanos() as f64 / N as f64;
        println!("pass={pass} x={x} parse+filter {filter_ns:.0} ns/pkt, counter bump {bump_ns:.0} ns/pkt, two varints {varint_ns:.0} ns/pkt");
    }
}
