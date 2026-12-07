//! Which sockets are bound to which of this host's addresses right now.
//!
//! The inbound filter asks a FRESH question for each new connection to an
//! overlay address: is a socket bound *specifically* to that address, in that
//! family, protocol and port (CONTRACT A8)? A wildcard bind (`0.0.0.0`, `::`)
//! and a loopback bind never publish: sshd and the like bind wildcard.
//!
//! A platform that cannot enumerate its sockets reliably returns `Err`, and
//! then nothing is auto-published there; `expose` is still the way in. That is
//! deliberate: a scan that is silently incomplete is worse than no scan.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A socket bound to one local address and port, with its transport protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundSocket {
    pub addr: IpAddr,
    pub proto: u8,
    pub port: u16,
}

/// A fresh observation of this host's bound sockets, or why there is none.
pub type Snapshot = Result<Vec<BoundSocket>, String>;

/// Parse one procfs socket table (`/proc/net/tcp`, `tcp6`, `udp`, `udp6`).
///
/// Rows in a bound state only: a TCP row must be LISTEN (`0A`); a UDP row is a
/// bound endpoint with a non-zero port. A wildcard address is skipped here as
/// well as at the lookup, so a parser that is too generous still cannot admit
/// one. A malformed row is an error: a table read in part must never be read
/// as authoritative.
pub fn parse_table(text: &str, proto: u8, v6: bool, tcp: bool) -> Result<Vec<BoundSocket>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first().is_some_and(|s| *s == "sl") {
            continue; // the header row
        }
        if f.len() < 4 {
            return Err(format!("row {n}: {} fields", f.len()));
        }
        if tcp && f[3] != "0A" {
            continue; // not a listener
        }
        if !tcp {
            // A connected UDP socket has a remote peer: it is a client, not a
            // service offered on this address, so it publishes nothing.
            let remote_port = f[2].split_once(':').map_or("", |(_, p)| p);
            if remote_port != "0000" {
                continue;
            }
        }
        let (addr, port) = f[1].split_once(':').ok_or_else(|| format!("row {n}: no port"))?;
        let port = u16::from_str_radix(port, 16).map_err(|e| format!("row {n}: port: {e}"))?;
        if port == 0 {
            continue; // not bound
        }
        let addr = if v6 {
            IpAddr::V6(v6_addr(addr).map_err(|e| format!("row {n}: {e}"))?)
        } else {
            IpAddr::V4(v4_addr(addr).map_err(|e| format!("row {n}: {e}"))?)
        };
        if addr.is_unspecified() {
            continue; // a wildcard bind never publishes
        }
        out.push(BoundSocket { addr, proto, port });
    }
    Ok(out)
}

/// A procfs IPv4 address: four bytes as a host-order `u32` in hex.
fn v4_addr(s: &str) -> Result<Ipv4Addr, String> {
    if s.len() != 8 {
        return Err(format!("v4 address {s:?}"));
    }
    let v = u32::from_str_radix(s, 16).map_err(|e| format!("v4 address {s:?}: {e}"))?;
    Ok(Ipv4Addr::from(v.to_ne_bytes()))
}

/// A procfs IPv6 address: four host-order `u32` words in hex.
fn v6_addr(s: &str) -> Result<Ipv6Addr, String> {
    if s.len() != 32 {
        return Err(format!("v6 address {s:?}"));
    }
    let mut b = [0u8; 16];
    for (i, chunk) in s.as_bytes().chunks(8).enumerate() {
        let word = std::str::from_utf8(chunk).map_err(|e| format!("v6 address: {e}"))?;
        let v = u32::from_str_radix(word, 16).map_err(|e| format!("v6 address {word:?}: {e}"))?;
        b[i * 4..i * 4 + 4].copy_from_slice(&v.to_ne_bytes());
    }
    Ok(Ipv6Addr::from(b))
}

/// Every socket bound on this host, freshly read.
#[cfg(target_os = "linux")]
pub fn snapshot() -> Snapshot {
    use tunlion_access::packet::{TCP, UDP};

    let mut out = Vec::new();
    for (path, proto, v6, tcp) in [
        ("/proc/net/tcp", TCP, false, true),
        ("/proc/net/tcp6", TCP, true, true),
        ("/proc/net/udp", UDP, false, false),
        ("/proc/net/udp6", UDP, true, false),
    ] {
        match std::fs::read_to_string(path) {
            Ok(text) => out.extend(parse_table(&text, proto, v6, tcp)?),
            // An absent IPv6 table is that family being off, not a partial read.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && v6 => {}
            Err(e) => return Err(format!("{path}: {e}")),
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Where this host cannot say which sockets are bound, nothing is published.
#[cfg(not(target_os = "linux"))]
pub fn snapshot() -> Snapshot {
    Err("this system cannot enumerate bound sockets; expose is still required".into())
}

/// `None` when this host can enumerate its bound sockets, else the reason it
/// cannot, in prose. The CLI reports it where a person looks after a refused
/// connection, so the way in (expose) is named without a command to copy.
pub fn available() -> Option<String> {
    match snapshot() {
        Ok(_) => None,
        Err(reason) => Some(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP_PROTO: u8 = tunlion_access::packet::TCP;

    const TCP_TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000 100 0 0 10 0
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000 100 0 0 10 0
   2: 0100007F:0016 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 1 1 0000 100 0 0 10 0
";

    #[test]
    fn a_listener_bound_to_an_exact_address_is_visible_and_a_wildcard_is_not() {
        let rows = parse_table(TCP_TABLE, TCP_PROTO, false, true).expect("parse");
        assert_eq!(
            rows,
            vec![BoundSocket { addr: "127.0.0.1".parse().unwrap(), proto: TCP_PROTO, port: 8080 }],
            "only the exact-address LISTEN row; the wildcard and the established row are not bound services"
        );
    }

    #[test]
    fn a_malformed_row_is_an_error_not_a_partial_table() {
        let bad = "  sl  local_address rem_address   st\n   0: 0100:1F90 00000000:0000 0A\n";
        assert!(parse_table(bad, TCP_PROTO, false, true).is_err());
        let no_port = "  sl  local_address rem_address   st\n   0: 0100007F 00000000:0000 0A\n";
        assert!(parse_table(no_port, TCP_PROTO, false, true).is_err());
    }

    #[test]
    fn ipv6_rows_decode_both_families_and_a_wildcard_is_skipped() {
        let text = "  sl  local_address rem_address   st\n   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A\n   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A\n";
        let rows = parse_table(text, TCP_PROTO, true, true).expect("parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].addr, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(rows[0].port, 8080);
    }

    #[test]
    fn a_udp_endpoint_needs_no_listen_state_but_a_wildcard_or_a_client_does_not_publish() {
        let text = "  sl  local_address rem_address   st\n   0: 0100007F:0035 00000000:0000 07\n   1: 00000000:0035 00000000:0000 07\n   2: 0100007F:C350 08080808:01BB 01\n";
        let rows = parse_table(text, tunlion_access::packet::UDP, false, false).expect("parse");
        assert_eq!(rows.len(), 1, "the bound service only: not the wildcard, not the client's connected socket");
        assert_eq!(rows[0].proto, tunlion_access::packet::UDP);
        assert_eq!(rows[0].port, 53);
    }
}
