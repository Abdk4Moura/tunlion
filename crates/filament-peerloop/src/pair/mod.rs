//! Pairing by spoken code (`tunlion add` / `tunlion join <code>`), headless.
//!
//! [`frames`] holds the sealed frames of the ceremony and the pure rules over
//! them; [`driver`] runs the whole ceremony on a signaling connection and
//! reports through [`driver::PairEvents`], so the CLI keeps its screens and a
//! library caller (Core) needs no terminal.

pub mod driver;
pub mod frames;

pub use driver::{
    drive, expose_cert, introduce_paired, persist_mesh_grant, Answer, ClaimStart, CodeScreen,
    PairEnd, PairEnv, PairEvents, PairOutcome, PairRequest, PairSignaling, PairSummary,
    SideCarrier, TemporaryAccess, CEREMONY_BUDGET, CODE_TTL,
};
pub use frames::*;
