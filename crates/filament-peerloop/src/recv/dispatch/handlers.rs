//! The handler's arms, as methods of [`RecvLoop`]: `phases/handle.rs`
//! matches the event and calls the arm's method, which destructures the
//! fields it uses, so its body reads as it did inline in the match.

use super::*;

mod channel_ready;
mod control;
mod control_files;
pub(super) mod control_fleet;
#[cfg(feature = "mesh")]
pub(in crate::recv::dispatch) use control_fleet::{record_binding_of_admitted_key, record_verified_announce_if};
pub(in crate::recv::dispatch) use control_links::{gossip_worth_sending, note_gossip_sent};
mod control_identity;
mod control_links;
mod control_pair;
mod control_shell;
mod links;
mod signaling;
mod stdin;
mod transfer;
