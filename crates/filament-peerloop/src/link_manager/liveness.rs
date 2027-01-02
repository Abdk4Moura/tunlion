//! Link-manager adapter for the state machine shared with the browser.

mod registry;
pub(crate) use registry::{RedialIntent, Registry};
pub use registry::{carries, ended_how, writable, TransportRef};
pub use filament_proto::link_liveness::{LinkLiveness, Liveness, Transition};
