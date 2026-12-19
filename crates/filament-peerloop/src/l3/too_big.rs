//! A packet larger than its link can carry: what the overlay does instead of
//! dropping it.
//!
//! The overlay is a router between the host and a peer's link. A link carries
//! IP packets up to its current QUIC datagram size; the TUN MTU is
//! [`filament_transport::direct::L3_MTU`], and every link starts able to carry
//! that ([`filament_transport::direct::initial_mtu`]). A packet can still be
//! too big when a link's path MTU falls (quinn's black-hole detection drops it
//! to 1200 bytes, 1162 per datagram). Then, as a router would:
//!
//! - IPv4 with DF set: ICMP Destination Unreachable, Fragmentation Needed
//!   (RFC 792, RFC 1191), carrying the link's size, written back to the host;
//! - IPv4 without DF: fragmented here (RFC 791) and sent as several datagrams;
//! - IPv6: ICMPv6 Packet Too Big (RFC 4443) with the link's size, when that is
//!   at least IPv6's minimum of 1280; below it IPv6 has no answer a host may
//!   act on (RFC 8200 section 5), so the packet is dropped and counted.
//!
//! Pure: bytes in, bytes out. The pump decides with [`decide`] and counts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IPv6's minimum link MTU (RFC 8200 section 5).
pub const IPV6_MIN_MTU: usize = 1280;

/// What to do with one packet read from the TUN for a link.
#[derive(Debug, PartialEq, Eq)]
pub enum Fit {
    /// It fits: send it as one datagram.
    Send,
    /// Write this ICMP or ICMPv6 error back into the TUN.
    Reply(Vec<u8>),
    /// Send these IPv4 fragments, one datagram each.
    Fragments(Vec<Vec<u8>>),
    /// Nothing a host can act on (IPv6 over a link below 1280, or a packet
    /// that does not parse). Counted by the caller.
    Drop,
}

/// Does `pkt` fit a link whose datagrams carry at most `max` bytes? `None`
/// (the link cannot say) is treated as fitting: the send then reports.
pub fn fits(len: usize, max: Option<usize>) -> bool {
    max.is_none_or(|m| len <= m)
}

/// The one decision for a packet and its link's current datagram size.
pub fn decide(pkt: &[u8], max: Option<usize>) -> Fit {
    if fits(pkt.len(), max) {
        return Fit::Send;
    }
    let max = max.unwrap_or(usize::MAX);
    match pkt.first().map(|b| b >> 4) {
        Some(4) => v4(pkt, max),
        Some(6) => v6(pkt, max),
        _ => Fit::Drop,
    }
}

fn v4(pkt: &[u8], max: usize) -> Fit {
    if pkt.len() < 20 {
        return Fit::Drop;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return Fit::Drop;
    }
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let df = flags_frag & 0x4000 != 0;
    if df {
        return match frag_needed(pkt, ihl, max) {
            Some(r) => Fit::Reply(r),
            None => Fit::Drop,
        };
    }
    match fragment_v4(pkt, ihl, max) {
        Some(f) => Fit::Fragments(f),
        None => Fit::Drop,
    }
}

/// RFC 1191 ICMP type 3 code 4. Source: the packet's destination (the host
/// learns the path MTU toward that address); destination: its source.
fn frag_needed(pkt: &[u8], ihl: usize, mtu: usize) -> Option<Vec<u8>> {
    // An ICMP error is never sent about an ICMP error (RFC 1122 3.2.2).
    if pkt[9] == 1 && pkt.get(ihl).is_some_and(|t| matches!(t, 3 | 4 | 5 | 11 | 12)) {
        return None;
    }
    let mtu = u16::try_from(mtu.min(usize::from(u16::MAX))).ok()?;
    let src = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let dst = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    // The invoking header plus 8 bytes of its payload (RFC 792), the minimum
    // every host parses.
    let quoted = &pkt[..(ihl + 8).min(pkt.len())];
    let mut icmp = vec![3u8, 4, 0, 0, 0, 0];
    icmp.extend_from_slice(&mtu.to_be_bytes());
    icmp.extend_from_slice(quoted);
    let c = checksum(&icmp, 0);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    Some(ipv4_packet(src, dst, 1, &icmp))
}

/// Split an IPv4 packet without DF into fragments of at most `max` bytes each
/// (RFC 791). Options are copied only into the first fragment (simplest legal
/// choice: a receiver accepts either).
fn fragment_v4(pkt: &[u8], ihl: usize, max: usize) -> Option<Vec<Vec<u8>>> {
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]])).min(pkt.len());
    let payload = pkt.get(ihl..total)?;
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_after = flags_frag & 0x2000 != 0;
    let base = usize::from(flags_frag & 0x1fff) * 8;
    // Payload per fragment: a multiple of 8 that fits with a 20-byte header
    // (later fragments drop the options, the first keeps them).
    let first_room = max.checked_sub(ihl)? & !7;
    let rest_room = max.checked_sub(20)? & !7;
    if first_room == 0 || rest_room == 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut off = 0;
    while off < payload.len() {
        let room = if off == 0 { first_room } else { rest_room };
        let end = (off + room).min(payload.len());
        let hl = if off == 0 { ihl } else { 20 };
        let mut f = Vec::with_capacity(hl + end - off);
        f.extend_from_slice(&pkt[..20]);
        if off == 0 {
            f.extend_from_slice(&pkt[20..ihl]);
        } else {
            f[0] = 0x45;
        }
        f.extend_from_slice(&payload[off..end]);
        let len = u16::try_from(f.len()).ok()?;
        f[2..4].copy_from_slice(&len.to_be_bytes());
        let mf = end < payload.len() || more_after;
        let fo = u16::try_from((base + off) / 8).ok()?;
        let ff = (flags_frag & 0x8000) | if mf { 0x2000 } else { 0 } | (fo & 0x1fff);
        f[6..8].copy_from_slice(&ff.to_be_bytes());
        f[10] = 0;
        f[11] = 0;
        let c = checksum(&f[..hl], 0);
        f[10..12].copy_from_slice(&c.to_be_bytes());
        out.push(f);
        off = end;
    }
    Some(out)
}

fn v6(pkt: &[u8], max: usize) -> Fit {
    if pkt.len() < 40 || max < IPV6_MIN_MTU {
        return Fit::Drop;
    }
    // An ICMPv6 error is never sent about an ICMPv6 error (RFC 4443 2.4(e)):
    // error types are 0 to 127. Extension headers are not walked; a packet
    // with one gets its Packet Too Big, which is always allowed.
    if pkt[6] == 58 && pkt.get(40).is_some_and(|t| *t < 128) {
        return Fit::Drop;
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(&pkt[24..40]);
    let src = Ipv6Addr::from(a);
    a.copy_from_slice(&pkt[8..24]);
    let dst = Ipv6Addr::from(a);
    let mtu = u32::try_from(max).unwrap_or(u32::MAX);
    // As much of the invoking packet as fits in a minimum-MTU reply.
    let quoted = &pkt[..(IPV6_MIN_MTU - 40 - 8).min(pkt.len())];
    let mut icmp = vec![2u8, 0, 0, 0];
    icmp.extend_from_slice(&mtu.to_be_bytes());
    icmp.extend_from_slice(quoted);
    let c = checksum(&icmp, pseudo_v6(src, dst, icmp.len(), 58));
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    Fit::Reply(ipv6_packet(src, dst, 58, &icmp))
}

fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(20 + body.len()).unwrap_or(u16::MAX);
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let c = checksum(&p, 0);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(body);
    p
}

fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next: u8, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).unwrap_or(u16::MAX);
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&len.to_be_bytes());
    p.push(next);
    p.push(64);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(body);
    p
}

fn pseudo_v6(src: Ipv6Addr, dst: Ipv6Addr, len: usize, next: u8) -> u32 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks(2).chain(dst.octets().chunks(2)) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    sum += len >> 16;
    sum += len & 0xffff;
    sum += u32::from(next);
    sum
}

/// The Internet checksum (RFC 1071) of `data`, starting from `init`.
fn checksum(data: &[u8], init: u32) -> u16 {
    let mut sum = init;
    let mut it = data.chunks_exact(2);
    for c in &mut it {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [b] = it.remainder() {
        sum += u32::from(*b) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The source address of an IP packet, for tests and diagnostics.
pub fn src_of(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))),
        6 if pkt.len() >= 40 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&pkt[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_v6(len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x60;
        let pl = u16::try_from(len - 40).unwrap();
        p[4..6].copy_from_slice(&pl.to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&"fdf1:1af7:c30d::1".parse::<Ipv6Addr>().unwrap().octets());
        p[24..40].copy_from_slice(&"fdf1:1af7:c30d::2".parse::<Ipv6Addr>().unwrap().octets());
        p
    }

    fn udp_v4(len: usize, df: bool) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        if df {
            p[6] = 0x40;
        }
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[198, 18, 0, 1]);
        p[16..20].copy_from_slice(&[198, 18, 0, 2]);
        for (i, b) in p[20..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let c = checksum(&p[..20], 0);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    #[test]
    fn a_packet_that_fits_is_sent() {
        assert_eq!(decide(&udp_v6(1280), Some(1280)), Fit::Send);
        assert_eq!(decide(&udp_v6(1280), None), Fit::Send);
    }

    #[test]
    fn ipv6_too_big_gets_packet_too_big_with_the_link_size() {
        let pkt = udp_v6(1400);
        let Fit::Reply(r) = decide(&pkt, Some(1300)) else { panic!("no reply") };
        assert_eq!(r[0] >> 4, 6);
        assert_eq!(r[6], 58, "ICMPv6");
        assert!(r.len() <= IPV6_MIN_MTU, "a PTB fits the minimum MTU");
        assert_eq!(&r[8..24], &pkt[24..40], "from the packet's destination");
        assert_eq!(&r[24..40], &pkt[8..24], "to the packet's source");
        assert_eq!(r[40], 2, "type Packet Too Big");
        assert_eq!(u32::from_be_bytes([r[44], r[45], r[46], r[47]]), 1300);
        assert_eq!(&r[48..88], &pkt[..40], "quotes the invoking header");
        // The checksum over pseudo-header and message verifies to zero.
        let mut src = [0u8; 16];
        src.copy_from_slice(&r[8..24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&r[24..40]);
        let body = &r[40..];
        assert_eq!(checksum(body, pseudo_v6(src.into(), dst.into(), body.len(), 58)), 0);
    }

    #[test]
    fn ipv6_over_a_link_below_1280_has_no_answer() {
        assert_eq!(decide(&udp_v6(1280), Some(1162)), Fit::Drop);
    }

    #[test]
    fn ipv4_with_df_gets_fragmentation_needed() {
        let pkt = udp_v4(1400, true);
        let Fit::Reply(r) = decide(&pkt, Some(1162)) else { panic!("no reply") };
        assert_eq!(r[9], 1, "ICMP");
        assert_eq!(checksum(&r[..20], 0), 0, "header checksum");
        assert_eq!(&r[12..16], &pkt[16..20]);
        assert_eq!(&r[16..20], &pkt[12..16]);
        assert_eq!((r[20], r[21]), (3, 4));
        assert_eq!(u16::from_be_bytes([r[26], r[27]]), 1162);
        assert_eq!(checksum(&r[20..], 0), 0, "ICMP checksum");
        assert_eq!(&r[28..48], &pkt[..20]);
    }

    #[test]
    fn ipv4_without_df_is_fragmented_and_reassembles() {
        let pkt = udp_v4(3000, false);
        let Fit::Fragments(fs) = decide(&pkt, Some(1162)) else { panic!("not fragmented") };
        assert!(fs.len() >= 3);
        let mut whole = vec![0u8; 3000 - 20];
        for (i, f) in fs.iter().enumerate() {
            assert!(f.len() <= 1162);
            assert_eq!(checksum(&f[..20], 0), 0);
            assert_eq!(&f[4..6], &pkt[4..6], "same id");
            let ff = u16::from_be_bytes([f[6], f[7]]);
            assert_eq!(ff & 0x2000 != 0, i + 1 < fs.len(), "MF on all but the last");
            let off = usize::from(ff & 0x1fff) * 8;
            whole[off..off + f.len() - 20].copy_from_slice(&f[20..]);
        }
        assert_eq!(&whole[..], &pkt[20..]);
    }

    #[test]
    fn no_error_about_an_error() {
        let mut p = udp_v6(1400);
        p[6] = 58;
        p[40] = 1;
        assert_eq!(decide(&p, Some(1300)), Fit::Drop);
        let mut q = udp_v4(1400, true);
        q[9] = 1;
        q[20] = 3;
        assert_eq!(decide(&q, Some(1162)), Fit::Drop);
    }
}
