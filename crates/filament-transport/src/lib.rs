//! The transport ladder: an authenticated byte pipe to a peer behind NAT, that
//! fails over.
//!
//! `net` is signalling and WebRTC; `direct` is authenticated QUIC with the
//! fallback ladder. Both implement the `Transport` trait, which is the whole
//! interface the layers above need: send bytes, receive bytes, tell me the
//! channel binding, tell me the route.
//!
//! # What it does not know
//!
//! Nothing here knows how to draw on a terminal, where this machine keeps config
//! files, how the user configured membership, or how to enumerate local
//! interfaces. Every correctness read arrives through an explicit
//! [`TransportContext`] owned by the calling engine; `hooks` is limited to
//! process-wide diagnostics and descriptive probes with safe defaults.
//!
//! That separation is why this could become a crate at all, and it was done as
//! its own step, before the files moved: the transport is what tunlion's
//! reliability rests on, and a half-verified transport is worse than a coupled
//! one.

pub mod clock;
pub mod direct;
pub mod control_limits;
mod context;
pub use context::TransportContext;
#[cfg(feature = "sim")]
pub use context::{HttpBackend, SignalingConnector};
pub mod heartbeat;
pub mod hooks;
pub mod http;
pub mod lan;
pub mod lane;
pub mod live;
pub mod net;
pub mod relay;
pub mod turn_bridge;
/// The underlay marking, from the signaling crate (the lowest one that opens
/// an underlay socket).
pub use filament_signal::underlay;
