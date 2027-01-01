//! CLI shim for the exit-route plan.
//!
//! The plan and its tests live in `filament_peerloop::l3::exit_route`. The
//! only CLI facts left are WHICH signaling server and STUN servers this
//! machine uses (its settings), so `underlay_addrs` reads them here, with the
//! TURN servers the signaling server last handed out, and hands them to the
//! library's resolver.

/// Every address this device reaches outside the overlay by name, resolved
/// now: the signaling server, the STUN list and the TURN servers in use.
/// Blocking; the overlay calls it off its event loop.
pub fn underlay_addrs() -> Vec<std::net::IpAddr> {
    let server = crate::settings::get_str("server", None)
        .unwrap_or_else(|| crate::DEFAULT_SERVER.to_string());
    let mut ice = filament_transport::net::stun_list(crate::settings::get_str("stun", None).as_deref());
    ice.extend(filament_transport::net::relay_urls());
    filament_peerloop::l3::exit_route::underlay_addrs_for(&server, &ice)
}
