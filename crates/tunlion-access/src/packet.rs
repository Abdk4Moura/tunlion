//! Strict IPv4 and IPv6 parsing for the inbound filter. A packet that is not
//! exactly well formed is refused, never guessed at.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMPV6: u8 = 58;

/// A transport five-tuple seen from our side: `local` is our address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    /// TCP, UDP, or ICMP/ICMPv6 (echo, keyed by its identifier).
    pub proto: u8,
    pub remote: IpAddr,
    pub rport: u16,
    pub local: IpAddr,
    pub lport: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// TCP or UDP with its ports.
    Ports { proto: u8, sport: u16, dport: u16 },
    /// ICMP/ICMPv6 echo request or reply.
    Echo { id: u16, request: bool },
    /// An ICMP/ICMPv6 error (unreachable, fragmentation needed / packet too
    /// big, time exceeded) and the flow its embedded header belongs to, seen
    /// from the side that sent the embedded packet.
    Error { embedded: Flow },
    /// A non-first fragment: no transport header of its own.
    Fragment,
    /// Any other protocol or ICMP type.
    Other { proto: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub body: Body,
}

impl Packet {
    /// The flow this packet opens or continues when we SEND it.
    pub fn outbound_flow(&self) -> Option<Flow> {
        match self.body {
            Body::Ports { proto, sport, dport } => {
                Some(Flow { proto, remote: self.dst, rport: dport, local: self.src, lport: sport })
            }
            Body::Echo { id, request: true } => {
                Some(Flow { proto: icmp_for(self.src), remote: self.dst, rport: id, local: self.src, lport: id })
            }
            _ => None,
        }
    }

    /// The flow this packet belongs to when we RECEIVE it.
    pub fn inbound_flow(&self) -> Option<Flow> {
        match self.body {
            Body::Ports { proto, sport, dport } => {
                Some(Flow { proto, remote: self.src, rport: sport, local: self.dst, lport: dport })
            }
            Body::Echo { id, request: false } => {
                Some(Flow { proto: icmp_for(self.src), remote: self.src, rport: id, local: self.dst, lport: id })
            }
            _ => None,
        }
    }
}

fn icmp_for(a: IpAddr) -> u8 {
    if a.is_ipv4() {
        ICMP
    } else {
        ICMPV6
    }
}

/// Why a packet could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// The smallest transport header a first fragment must carry whole, so a
/// later fragment can never rewrite the ports or TCP flags (RFC 1858, 3128).
fn min_l4(proto: u8) -> usize {
    match proto {
        TCP => 20,
        UDP | ICMP | ICMPV6 => 8,
        _ => 0,
    }
}

pub fn parse(pkt: &[u8]) -> Result<Packet, Malformed> {
    parse_at(pkt, true)
}

/// `outer`: an ICMP error's embedded packet is truncated by design, so only
/// its addresses and the first 8 transport bytes are required there.
fn parse_at(pkt: &[u8], outer: bool) -> Result<Packet, Malformed> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => parse_v4(pkt, outer),
        Some(6) => parse_v6(pkt, outer),
        _ => Err(Malformed("not IPv4 or IPv6")),
    }
}

fn checksum_ok(h: &[u8]) -> bool {
    let mut sum: u32 = 0;
    for c in h.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn parse_v4(pkt: &[u8], outer: bool) -> Result<Packet, Malformed> {
    if pkt.len() < 20 {
        return Err(Malformed("short IPv4 header"));
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return Err(Malformed("bad IPv4 header length"));
    }
    let total = usize::from(be16(pkt, 2));
    if outer {
        if total < ihl || total > pkt.len() {
            return Err(Malformed("bad IPv4 total length"));
        }
        if !checksum_ok(&pkt[..ihl]) {
            return Err(Malformed("bad IPv4 header checksum"));
        }
    }
    let end = if outer { total } else { pkt.len() };
    let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
    let frag = be16(pkt, 6);
    if frag & 0x8000 != 0 {
        return Err(Malformed("IPv4 reserved flag set"));
    }
    let offset = frag & 0x1fff;
    let more = frag & 0x2000 != 0;
    let proto = pkt[9];
    if offset != 0 {
        if !outer {
            return Err(Malformed("embedded fragment"));
        }
        // An offset of 8 bytes could overwrite TCP flags (RFC 1858).
        if offset < 2 {
            return Err(Malformed("tiny IPv4 fragment offset"));
        }
        return Ok(Packet { src, dst, body: Body::Fragment });
    }
    let l4 = &pkt[ihl..end];
    if more && outer && l4.len() < min_l4(proto) {
        return Err(Malformed("first fragment without a whole transport header"));
    }
    Ok(Packet { src, dst, body: transport(proto, l4, outer, false, !more)? })
}

fn parse_v6(pkt: &[u8], outer: bool) -> Result<Packet, Malformed> {
    if pkt.len() < 40 {
        return Err(Malformed("short IPv6 header"));
    }
    let plen = usize::from(be16(pkt, 4));
    if outer && 40 + plen != pkt.len() {
        return Err(Malformed("bad IPv6 payload length"));
    }
    let end = if outer { 40 + plen } else { pkt.len() };
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&pkt[8..24]);
    d.copy_from_slice(&pkt[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(s));
    let dst = IpAddr::V6(Ipv6Addr::from(d));
    let mut next = pkt[6];
    let mut at = 40;
    let mut first_fragment = false;
    // Walk the extension headers. Each may appear at most once in the chain we
    // accept; anything we do not know is refused rather than skipped.
    let mut seen = 0u32;
    loop {
        let bit = match next {
            0 => 1,
            43 => 2,
            44 => 4,
            60 => 8,
            _ => break,
        };
        if seen & bit != 0 || (next == 0 && at != 40) {
            return Err(Malformed("repeated or misplaced IPv6 extension header"));
        }
        seen |= bit;
        if next == 44 {
            if end < at + 8 {
                return Err(Malformed("short IPv6 fragment header"));
            }
            let fo = be16(pkt, at + 2);
            let offset = fo >> 3;
            let more = fo & 1 != 0;
            let nh = pkt[at];
            if offset != 0 {
                if !outer {
                    return Err(Malformed("embedded fragment"));
                }
                if offset < 2 {
                    return Err(Malformed("tiny IPv6 fragment offset"));
                }
                return Ok(Packet { src, dst, body: Body::Fragment });
            }
            first_fragment = more;
            next = nh;
            at += 8;
        } else {
            if end < at + 8 {
                return Err(Malformed("short IPv6 extension header"));
            }
            let len = (usize::from(pkt[at + 1]) + 1) * 8;
            if end < at + len {
                return Err(Malformed("truncated IPv6 extension header"));
            }
            next = pkt[at];
            at += len;
        }
    }
    // The upper-layer header must start before the end of the packet; a
    // first fragment must carry it whole (RFC 7112).
    let l4 = &pkt[at..end];
    if first_fragment && outer && l4.len() < min_l4(next) {
        return Err(Malformed("first fragment without a whole transport header"));
    }
    Ok(Packet { src, dst, body: transport(next, l4, outer, true, !first_fragment)? })
}

/// `whole`: not the first fragment of a larger packet, so lengths must agree.
fn transport(proto: u8, l4: &[u8], outer: bool, v6: bool, whole: bool) -> Result<Body, Malformed> {
    match proto {
        TCP | UDP => {
            let need = if outer && proto == TCP { 20 } else { 8 };
            if l4.len() < need {
                return Err(Malformed("short transport header"));
            }
            if outer && proto == TCP {
                let off = usize::from(l4[12] >> 4) * 4;
                if off < 20 || (whole && off > l4.len()) {
                    return Err(Malformed("bad TCP data offset"));
                }
            }
            if outer && whole && proto == UDP && usize::from(be16(l4, 4)) != l4.len() {
                return Err(Malformed("bad UDP length"));
            }
            Ok(Body::Ports { proto, sport: be16(l4, 0), dport: be16(l4, 2) })
        }
        ICMP if !v6 => icmp(l4, outer, false),
        ICMPV6 if v6 => icmp(l4, outer, true),
        ICMP | ICMPV6 => Err(Malformed("ICMP of the wrong family")),
        _ => Ok(Body::Other { proto }),
    }
}

fn icmp(l4: &[u8], outer: bool, v6: bool) -> Result<Body, Malformed> {
    if l4.len() < 8 {
        return Err(Malformed("short ICMP header"));
    }
    let (ty, code) = (l4[0], l4[1]);
    let (echo_req, echo_rep) = if v6 { (128, 129) } else { (8, 0) };
    if ty == echo_req || ty == echo_rep {
        if code != 0 {
            return Err(Malformed("ICMP echo with a code"));
        }
        return Ok(Body::Echo { id: be16(l4, 4), request: ty == echo_req });
    }
    // Errors: v4 unreachable (3, code 4 = fragmentation needed) and time
    // exceeded (11); v6 unreachable (1), packet too big (2), time exceeded (3).
    let error = if v6 { matches!(ty, 1..=3) } else { matches!(ty, 3 | 11) };
    if !error {
        return Ok(Body::Other { proto: if v6 { ICMPV6 } else { ICMP } });
    }
    if !outer {
        return Err(Malformed("an ICMP error inside an ICMP error"));
    }
    let inner = parse_at(&l4[8..], false)?;
    if inner.src.is_ipv4() == v6 {
        return Err(Malformed("ICMP error embedding the wrong family"));
    }
    // The embedded packet is one WE sent: its source is our side.
    let embedded = match inner.body {
        Body::Ports { proto, sport, dport } => {
            Flow { proto, remote: inner.dst, rport: dport, local: inner.src, lport: sport }
        }
        Body::Echo { id, request: true } => {
            Flow { proto: icmp_for(inner.src), remote: inner.dst, rport: id, local: inner.src, lport: id }
        }
        _ => return Err(Malformed("ICMP error embedding no flow")),
    };
    Ok(Body::Error { embedded })
}

/// Builders for tests and demos: well-formed packets with correct lengths and
/// IPv4 header checksums.
pub mod build {
    use super::*;

    fn csum(h: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for c in h.chunks(2) {
            sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    pub fn ip(src: IpAddr, dst: IpAddr, proto: u8, l4: &[u8]) -> Vec<u8> {
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut p = vec![0u8; 20];
                p[0] = 0x45;
                p[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
                p[8] = 64;
                p[9] = proto;
                p[12..16].copy_from_slice(&s.octets());
                p[16..20].copy_from_slice(&d.octets());
                let c = csum(&p);
                p[10..12].copy_from_slice(&c.to_be_bytes());
                p.extend_from_slice(l4);
                p
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut p = vec![0u8; 40];
                p[0] = 0x60;
                p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
                p[6] = proto;
                p[7] = 64;
                p[8..24].copy_from_slice(&s.octets());
                p[24..40].copy_from_slice(&d.octets());
                p.extend_from_slice(l4);
                p
            }
            _ => panic!("mixed families"),
        }
    }

    pub fn tcp(src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = 0x02; // SYN
        ip(src, dst, TCP, &t)
    }

    pub fn udp(src: IpAddr, sport: u16, dst: IpAddr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = vec![0u8; 8];
        u[0..2].copy_from_slice(&sport.to_be_bytes());
        u[2..4].copy_from_slice(&dport.to_be_bytes());
        u[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        u.extend_from_slice(payload);
        ip(src, dst, UDP, &u)
    }

    /// An ICMP error from `src` to `dst` embedding `inner` (a packet we sent).
    pub fn icmp_error(src: IpAddr, dst: IpAddr, inner: &[u8]) -> Vec<u8> {
        let v6 = src.is_ipv6();
        let mut m = vec![if v6 { 2 } else { 3 }, if v6 { 0 } else { 4 }, 0, 0, 0, 0, 0x05, 0x00];
        m.extend_from_slice(&inner[..inner.len().min(if v6 { 1232 } else { 548 })]);
        ip(src, dst, if v6 { ICMPV6 } else { ICMP }, &m)
    }

    pub fn echo(src: IpAddr, dst: IpAddr, id: u16, request: bool) -> Vec<u8> {
        let v6 = src.is_ipv6();
        let ty = match (v6, request) {
            (false, true) => 8,
            (false, false) => 0,
            (true, true) => 128,
            (true, false) => 129,
        };
        let mut m = vec![ty, 0, 0, 0, 0, 0, 0, 1];
        m[4..6].copy_from_slice(&id.to_be_bytes());
        ip(src, dst, if v6 { ICMPV6 } else { ICMP }, &m)
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn well_formed_packets_parse_in_both_families() {
        for (s, d) in [("10.0.0.1", "10.0.0.2"), ("fd00::1", "fd00::2")] {
            let p = parse(&tcp(a(s), 40000, a(d), 22)).unwrap();
            assert_eq!(p.body, Body::Ports { proto: TCP, sport: 40000, dport: 22 });
            let p = parse(&udp(a(s), 53, a(d), 5353, b"hi")).unwrap();
            assert_eq!(p.body, Body::Ports { proto: UDP, sport: 53, dport: 5353 });
            let p = parse(&echo(a(s), a(d), 7, true)).unwrap();
            assert_eq!(p.body, Body::Echo { id: 7, request: true });
            let ours = tcp(a(d), 50000, a(s), 443);
            let p = parse(&icmp_error(a(s), a(d), &ours)).unwrap();
            assert_eq!(
                p.body,
                Body::Error { embedded: Flow { proto: TCP, remote: a(s), rport: 443, local: a(d), lport: 50000 } }
            );
        }
    }

    #[test]
    fn malformed_packets_are_refused() {
        let good = tcp(a("10.0.0.1"), 1, a("10.0.0.2"), 2);
        assert!(parse(&[]).is_err());
        assert!(parse(&good[..19]).is_err(), "short header");
        assert!(parse(&good[..30]).is_err(), "total length beyond the buffer");
        let mut bad = good.clone();
        bad[10] ^= 1;
        assert!(parse(&bad).is_err(), "bad checksum");
        let mut bad = good.clone();
        bad[0] = 0x44;
        assert!(parse(&bad).is_err(), "IHL below 5");
        let mut bad = good.clone();
        bad[0] = 0x55;
        assert!(parse(&bad).is_err(), "version 5");
        let v6 = tcp(a("fd00::1"), 1, a("fd00::2"), 2);
        assert!(parse(&v6[..50]).is_err(), "payload length disagrees");
        let mut bad = udp(a("10.0.0.1"), 1, a("10.0.0.2"), 2, b"abc");
        let n = bad.len();
        bad[24..26].copy_from_slice(&(100u16).to_be_bytes());
        assert_eq!(bad.len(), n);
        assert!(parse(&bad).is_err(), "UDP length disagrees");
        // an ICMP error that embeds nothing parseable
        let junk = icmp_error(a("10.0.0.1"), a("10.0.0.2"), &[0x45, 0, 0]);
        assert!(parse(&junk).is_err());
    }

    #[test]
    fn fragments_cannot_rewrite_a_transport_header() {
        let mut f = tcp(a("10.0.0.1"), 1, a("10.0.0.2"), 2);
        // offset 1 (8 bytes): the tiny-fragment attack
        f[6..8].copy_from_slice(&1u16.to_be_bytes());
        f[10..12].copy_from_slice(&[0, 0]);
        let c = { let mut s: u32 = f[..20].chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum(); while s > 0xffff { s = (s & 0xffff) + (s >> 16); } !(s as u16) };
        f[10..12].copy_from_slice(&c.to_be_bytes());
        assert!(parse(&f).is_err());
    }
}
