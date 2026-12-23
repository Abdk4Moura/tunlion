//! The phases of one receive-loop pass, as methods of [`RecvLoop`]. The pass
//! (`recv_loop.rs`) calls them in order; each destructures the fields it
//! uses, so its body reads as it did inline in the loop.

use super::*;

mod completion;
mod ctl;
mod exit;
mod fleet_gates;
mod handle;
mod parked;
mod prelude;
mod session;
mod signaling;
mod store_done;
pub(in crate::recv::dispatch) use store_done::cut_links;
mod upkeep;
#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) use upkeep::l3_started_status;
