//! Relayed QUIC: a TURN allocation (RFC 8656) used as the UDP socket under a
//! direct-QUIC link, so a relayed link between two tunlion devices is the same
//! link as a direct one. See docs/design/quic-over-turn.md.
//!
//! This module holds, so far:
//!
//! - [`turn_client`]: the control transactions on one allocation (Allocate,
//!   Refresh, CreatePermission, ChannelBind) and the ChannelData framing,
//!   built on the `turn` and `stun` crates' message types, on a UDP socket this
//!   module owns. The data path never sends Send indications.
//! - [`probe`]: step 0 of the design, the measured answers to what a TURN server
//!   does with ChannelBind, relay to relay, DONT-FRAGMENT and a credential that
//!   expires under a live allocation. The same probe runs against the
//!   in-process `turn::server` (the gate) and against our coturn and Cloudflare
//!   (the live check, an ignored test fed from a credentials file).

pub mod leg;
pub mod path;
pub mod pool;
pub mod probe;
pub mod servers;
pub mod socket;
pub mod turn_client;

#[cfg(test)]
mod race_tests;
#[cfg(test)]
mod socket_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod throughput_tests;
