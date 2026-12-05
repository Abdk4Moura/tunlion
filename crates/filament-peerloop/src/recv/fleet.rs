//! Fleet link-shape decisions the receive dispatch asks before routing.
//!
//! Moved from `cli/src/fleet_support.rs`: these are pure reads over `Conn`
//! (and the fleet rendezvous secret), with no terminal or host effect.

use crate::conn::Conn;

/// May a route be installed to this peer? A direct-QUIC link always can (real
/// QUIC datagrams). A relay link only when the peer advertised relay datagrams.
pub fn route_ok(conn: &Conn, pid: &str, peer_relay_datagrams: bool) -> bool {
    conn.link(pid).map(|l| l.direct).unwrap_or(false) || peer_relay_datagrams
}

/// Is this link one that must prove itself with a `fleet-hello`?
pub fn shaped_link(conn: &Conn, pid: &str, rv: Option<&str>) -> bool {
    conn.link(pid)
        .map(|l| {
            !l.trusted
                && match &l.expected_secret {
                    None => true,
                    Some((_, secret)) => rv == Some(secret.as_str()),
                }
        })
        .unwrap_or(false)
}

/// What a `fleet-hello` that does not verify for this owner does to its link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectedHello {
    /// Nothing: the link is paired, and its authority is the pairing's. A
    /// device of another owner answers every nonce with its own hello; that
    /// admits nothing here and ends nothing. Only a note is written.
    Ignore,
    /// The link was met on the fleet channel and claims fleet standing it
    /// cannot prove: refused and dropped.
    Drop,
}

/// The rule behind [`RejectedHello`]: only a fleet-shaped (sibling) link,
/// [`shaped_link`], is dropped. Pure.
pub fn rejected_hello_action(sibling_link: bool) -> RejectedHello {
    if sibling_link {
        RejectedHello::Drop
    } else {
        RejectedHello::Ignore
    }
}

/// Must L3 wait for `fleet-hello` on this link?
pub fn identity_pending(conn: &Conn, pid: &str, pending: bool, verified: bool) -> bool {
    if !pending || verified {
        return false;
    }
    conn.link(pid)
        .map(|l| l.expected_secret.is_none())
        .unwrap_or(true)
}

#[cfg(test)]
mod rejected_hello_tests {
    use super::*;

    /// A hello that does not verify is dropped only on a sibling link; on a
    /// paired link it is ignored, and the ignoring arm writes notes and
    /// nothing else (no record, principal, proven key, standing or link role).
    #[test]
    fn a_rejected_hello_drops_only_a_sibling_link() {
        assert_eq!(rejected_hello_action(true), RejectedHello::Drop, "an impostor on the fleet channel is dropped");
        assert_eq!(rejected_hello_action(false), RejectedHello::Ignore, "a paired link is left alone");
        let src = include_str!("dispatch/handlers/control_fleet.rs");
        let start = src.find("== crate::recv::fleet::RejectedHello::Ignore =>").expect("the ignore arm");
        let arm = &src[start..];
        let end = arm.find("\n                    Err(e) => {").expect("the drop arm follows");
        let arm = &arm[..end];
        for effect in [
            "drop_link", "link_mut", "admit", "insert(", "remove(", "fleet_standing", "fleet_verified",
            "fleet_pending", "store", "set_peer", "identity_",
        ] {
            assert!(!arm.contains(effect), "the ignore arm changes state ({effect}): {arm}");
        }
        assert!(arm.contains("fleet_hello_note"), "the ignore arm still notes the hello");
    }
}
