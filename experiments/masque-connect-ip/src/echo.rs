//! What the bench does with a packet the product's gate let through: answer an echo request, and
//! count. No decision is made here; whether a packet passes is `Gate::inbound`'s.

use std::collections::BTreeMap;

pub type Key = [u8; 32];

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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use tunlion_access::packet::build;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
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
