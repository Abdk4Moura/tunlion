//! CLI shim over `filament_peerloop::send::liveness`.
//!
//! The sentences and bounds moved with the send engine. Keeping this module
//! name means every existing CLI call site resolves to the one implementation.

#![allow(unused_imports)]

pub(crate) use filament_peerloop::send::liveness::{
    disconnect_line, ladder_exhausted_message, link_down_window, link_reads_down, receiver_gone_message, receiver_gone_outcome,
    receiver_stalled_message, still_waiting_line, link_identity, DownClock, LinkHeard,
    OwedProgress, HEARTBEAT,
};
