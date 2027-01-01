//! Tunnel bypass by socket: tunlion's own underlay sockets (the direct QUIC
//! endpoints, TURN allocations and bridges, the punch socket) are marked as
//! underlay where they are made, through [`bind_underlay`], so an exit
//! route on this device cannot capture them whatever address they talk to.
//!
//! - Linux: `SO_MARK` [`MARK`], which the exit policy table's rule
//!   (`l3::exit_route::install_plan`, `fwmark .. lookup main`) sends to the
//!   main table ahead of the exit table. Needs CAP_NET_ADMIN, which a device
//!   that installs exit routes has.
//! - macOS: `IP_BOUND_IF` / `IPV6_BOUND_IF` to the physical interface while
//!   an exit route is installed ([`set_physical_interface`]): a bound socket
//!   leaves by its interface, past the split routes on the utun. A socket
//!   made before the exit came on is not rebound; its path stays kept off
//!   the route by address (`L3::set_link_underlay`), as are the sockets this
//!   crate does not make itself (webrtc-rs's ICE and TURN sockets, the
//!   signaling client's).
//! - Windows would need the socket bound to the physical interface's
//!   address with `IP_UNICAST_IF`; there is no exit client there yet.

use std::sync::atomic::{AtomicU32, Ordering};

/// The Linux fwmark of an underlay socket.
pub const MARK: u32 = 0x5182;

/// The physical interface's index while an exit route is installed (macOS);
/// 0 while none is.
static BOUND_IF: AtomicU32 = AtomicU32::new(0);

/// The interface new underlay sockets are bound to, or none.
pub fn set_physical_interface(index: Option<u32>) {
    BOUND_IF.store(index.unwrap_or(0), Ordering::Relaxed);
}

/// The interface new underlay sockets are bound to now, if any.
pub fn physical_interface() -> Option<u32> {
    std::num::NonZeroU32::new(BOUND_IF.load(Ordering::Relaxed)).map(|n| n.get())
}

/// Mark one socket of tunlion's own as underlay (see the module). Best
/// effort: a socket that cannot be marked still works, and is kept off an
/// exit route by address instead.
#[cfg(unix)]
pub fn bind_underlay(sock: &impl std::os::fd::AsFd) {
    let s = socket2::SockRef::from(sock);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = s.set_mark(MARK);
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        if let Some(i) = physical_interface().and_then(std::num::NonZeroU32::new) {
            // The family is not known before bind; the wrong one refuses.
            let _ = s.bind_device_by_index_v4(Some(i));
            let _ = s.bind_device_by_index_v6(Some(i));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios")))]
    {
        let _ = s;
    }
}

/// No exit client on this platform yet (see the module).
#[cfg(windows)]
pub fn bind_underlay(_sock: &impl std::os::windows::io::AsSocket) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exit_sets_and_clears_the_interface() {
        set_physical_interface(Some(14));
        assert_eq!(physical_interface(), Some(14));
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        bind_underlay(&s);
        set_physical_interface(None);
        assert_eq!(physical_interface(), None);
    }
}
