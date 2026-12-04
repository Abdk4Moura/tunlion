//! tunlion's access engine: the one place the access rules live.
//!
//! A functional core. [`Engine`] takes the held, already-verified signed
//! objects, each device's local settings, the facts about the world it is
//! asked about ([`World`]) and the time, and answers a question with a
//! decision and its [`Reason`]. [`filter`] is the stateful per-peer inbound
//! packet filter that calls it for every new packet arriving from a peer, and
//! [`packet`] the strict IPv4/IPv6 parser in front of it.
//!
//! Nothing here reads a file, a socket or a clock. The daemon (the imperative
//! shell) verifies signatures, holds the store, enumerates interface addresses
//! and passes the time in.
//!
//! The rules are `docs/design-access.md` and CONTRACT.md "Access model"
//! (A1-A14). `proofs/access_model.py` is the reference: this crate must
//! reproduce its decisions and reasons, and the tests replay every row of
//! `proofs/access_vectors.json`. [`codes`] mints and redeems long codes
//! (temporary connections from any device) and [`names`] resolves service and
//! device names; both replay the model's code and name cases.

pub mod codes;
pub mod engine;
pub mod filter;
pub mod names;
pub mod net;
pub mod objects;
pub mod packet;

pub use engine::{Ask, Engine, Reason, Service};
pub use net::Prefix;
pub use objects::*;
