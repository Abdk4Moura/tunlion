//! RFC 9484 capsules and the datagram context, nothing else. No tunlion type
//! here: this file is the part that could go upstream.

use std::net::IpAddr;

pub const ADDRESS_ASSIGN: u64 = 0x01;
pub const ADDRESS_REQUEST: u64 = 0x02;
pub const ROUTE_ADVERTISEMENT: u64 = 0x03;

/// QUIC variable-length integer (RFC 9000 section 16). `None` when `b` is short.
pub fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let n = 1usize << (first >> 6);
    if b.len() < n {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for x in &b[1..n] {
        v = (v << 8) | u64::from(*x);
    }
    Some((v, n))
}

pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Assigned {
    pub request_id: u64,
    pub addr: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Range {
    pub start: IpAddr,
    pub end: IpAddr,
    pub proto: u8,
}

fn put_ip(out: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => {
            out.push(4);
            out.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            out.push(6);
            out.extend_from_slice(&a.octets());
        }
    }
}

fn get_ip(b: &[u8]) -> Option<(IpAddr, usize)> {
    match *b.first()? {
        4 if b.len() >= 5 => Some((IpAddr::from(<[u8; 4]>::try_from(&b[1..5]).ok()?), 5)),
        6 if b.len() >= 17 => Some((IpAddr::from(<[u8; 16]>::try_from(&b[1..17]).ok()?), 17)),
        _ => None,
    }
}

fn capsule(ty: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, ty);
    put_varint(&mut out, value.len() as u64);
    out.extend_from_slice(value);
    out
}

pub fn address_assign(list: &[Assigned]) -> Vec<u8> {
    let mut v = Vec::new();
    for a in list {
        put_varint(&mut v, a.request_id);
        put_ip(&mut v, a.addr);
        v.push(a.prefix_len);
    }
    capsule(ADDRESS_ASSIGN, &v)
}

pub fn route_advertisement(list: &[Range]) -> Vec<u8> {
    let mut v = Vec::new();
    for r in list {
        // RFC 9484 4.8: version, start, end, protocol; the version byte is shared.
        put_ip(&mut v, r.start);
        match r.end {
            IpAddr::V4(e) => v.extend_from_slice(&e.octets()),
            IpAddr::V6(e) => v.extend_from_slice(&e.octets()),
        }
        v.push(r.proto);
    }
    capsule(ROUTE_ADVERTISEMENT, &v)
}

pub fn parse_address_list(mut b: &[u8]) -> Option<Vec<Assigned>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (request_id, n) = get_varint(b)?;
        b = &b[n..];
        let (addr, n) = get_ip(b)?;
        b = &b[n..];
        let prefix_len = *b.first()?;
        b = &b[1..];
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix_len > max {
            return None;
        }
        out.push(Assigned { request_id, addr, prefix_len });
    }
    Some(out)
}

/// One whole capsule off the front of `b`: (type, value, bytes used). `None` when
/// it is not all here yet. A capsule type we do not know is returned as is; the
/// caller skips it (RFC 9297 section 3.2).
pub fn next_capsule(b: &[u8]) -> Option<(u64, &[u8], usize)> {
    let (ty, n1) = get_varint(b)?;
    let (len, n2) = get_varint(&b[n1..])?;
    let end = n1 + n2 + usize::try_from(len).ok()?;
    (b.len() >= end).then(|| (ty, &b[n1 + n2..end], end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip_at_every_width() {
        for v in [0u64, 63, 64, 16383, 16384, 0x3fff_ffff, 0x4000_0000, (1 << 62) - 1] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(get_varint(&b), Some((v, b.len())));
        }
        assert_eq!(get_varint(&[0x40]), None, "a short two-byte varint is not read");
    }

    #[test]
    fn rfc_9000_varint_vectors() {
        assert_eq!(get_varint(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]), Some((151_288_809_941_952_652, 8)));
        assert_eq!(get_varint(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494_878_333, 4)));
        assert_eq!(get_varint(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(get_varint(&[0x25]), Some((37, 1)));
    }

    #[test]
    fn address_assign_round_trips() {
        let l = vec![Assigned { request_id: 0, addr: "fd00::1".parse().unwrap(), prefix_len: 128 }];
        let c = address_assign(&l);
        let (ty, v, used) = next_capsule(&c).unwrap();
        assert_eq!((ty, used), (ADDRESS_ASSIGN, c.len()));
        assert_eq!(parse_address_list(v), Some(l));
    }

    #[test]
    fn a_partial_capsule_waits_and_a_long_prefix_is_refused() {
        let c = address_assign(&[Assigned { request_id: 1, addr: "10.0.0.1".parse().unwrap(), prefix_len: 32 }]);
        assert!(next_capsule(&c[..c.len() - 1]).is_none());
        assert_eq!(parse_address_list(&[0, 4, 10, 0, 0, 1, 33]), None);
    }
}
