pub mod assertions;
pub mod corpus;
pub mod fleet;
pub mod fuzz;
pub mod mesh;
pub mod net;
pub mod oneshot;
pub mod semantic;
pub mod sender;
pub mod store;
pub mod link_trace;
pub mod world;

pub use assertions::{
    evaluate_oracles, AssertionReport, AlwaysFailure, OracleKind, OracleViolation,
};
pub use corpus::PersistedSchedule;
pub use fuzz::{CampaignConfig, CampaignReport, Finding, Fuzzer, FuzzSchedule, GuideFlags};
pub use net::{Fault, HangSite, MessageChaosPolicy, Proto, SimNetwork, SimRng};
pub use semantic::{
    NodeProtoState, ProtoEvent, SemanticAction, SemanticFault, SemanticTrigger, SignalMsgKind,
    StateEdge, StateTransition,
};
pub use link_trace::LinkEvent;
pub use world::{
    CapStatusResult, L3Routes, NodeSpec, OneShotDial, ScheduledFault, SimConfig, SimSend, SimMutant, SimOutcome, SimTraceEntry,
    SimWorld,
};

#[cfg(test)]
mod shipped_membership_tests {
    /// The simulated node's identity port answers who is a member by asking
    /// the shipped `DeviceStore` over the node's real access store, the way
    /// the daemon does. It carries no membership rule of its own: no standing
    /// computation, no `in_mesh`, no copy of the recognition rule. (Before, it
    /// re-implemented `DeviceStore::mesh_standing` and `sibling_recognized`
    /// by hand, so the simulator could agree with itself while the shipped
    /// code did something else.)
    #[test]
    fn the_sim_identity_asks_the_shipped_store_for_membership() {
        let world = tunlion_source_scan::source!("world.rs");
        for banned in [concat!("fn in_", "mesh"), concat!("self.in_", "mesh("), concat!("standing", "_of(")] {
            assert!(!world.contains(banned), "sim/world.rs answers membership itself: `{banned}`");
        }
        assert!(
            world.contains("mesh_standing(") || world.contains("sibling_admissible("),
            "sim/world.rs asks DeviceStore for the standing"
        );
    }
}
