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
    /// A hello of this owner that fails (an expired certificate, a bad
    /// binding) on a paired link: any fleet standing an earlier hello gave the
    /// link ends; the link and its pairing stay.
    Unadmit,
    /// The link was met on the fleet channel and claims fleet standing it
    /// cannot prove: refused and dropped.
    Drop,
}

/// The rule behind [`RejectedHello`]: a fleet-shaped (sibling) link,
/// [`shaped_link`], is dropped; on a paired link only another owner's hello is
/// ignored, and this owner's failing one ends the link's fleet standing.
/// `cross_owner`: the hello's certificate names an owner other than this one.
/// Pure.
pub fn rejected_hello_action(sibling_link: bool, cross_owner: bool) -> RejectedHello {
    match (sibling_link, cross_owner) {
        (true, _) => RejectedHello::Drop,
        (false, true) => RejectedHello::Ignore,
        (false, false) => RejectedHello::Unadmit,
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
        assert_eq!(rejected_hello_action(true, true), RejectedHello::Drop, "an impostor on the fleet channel is dropped");
        assert_eq!(rejected_hello_action(true, false), RejectedHello::Drop, "a failing sibling is dropped");
        assert_eq!(rejected_hello_action(false, true), RejectedHello::Ignore, "another owner's hello on a paired link");
        assert_eq!(
            rejected_hello_action(false, false),
            RejectedHello::Unadmit,
            "this owner's failing hello ends the paired link's fleet standing"
        );
        let src = include_str!("dispatch/handlers/control_fleet.rs");
        let start = src.find("== crate::recv::fleet::RejectedHello::Ignore =>").expect("the ignore arm");
        let arm = &src[start..];
        let end = arm.find("\n                    Err(e) if").expect("the unadmit arm follows");
        let arm = &arm[..end];
        for effect in [
            "drop_link", "link_mut", "admit", "insert(", "remove(", "fleet_standing", "fleet_verified",
            "fleet_pending", "store", "set_peer", "identity_",
        ] {
            assert!(!arm.contains(effect), "the ignore arm changes state ({effect}): {arm}");
        }
        assert!(arm.contains("fleet_hello_note"), "the ignore arm still notes the hello");
        let start = src.find("== crate::recv::fleet::RejectedHello::Unadmit =>").expect("the unadmit arm");
        let arm = &src[start..];
        let arm = &arm[..arm.find("\n                    Err(e) => {").expect("the drop arm follows")];
        assert!(arm.contains("fleet_verified.remove(&pid)") && arm.contains("fleet_standing.forget(&pid)"), "the unadmit arm ends fleet standing: {arm}");
        assert!(!arm.contains("drop_link"), "the unadmit arm keeps the paired link: {arm}");
    }
}
