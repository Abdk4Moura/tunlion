//! The peer loop's policy, without the host.
//!
//! This is the host-free decision layer of `cli/src/conn.rs`, carved out so the
//! later move of `Conn` itself is a `git mv`. Everything here decides something
//! about the LINKS, and nothing here has an opinion about how a peer was found,
//! authenticated or named, where files live on this machine, or how anything is
//! rendered to a terminal. That is the test `docs/design/libtunlion.md` sets for
//! what may leave the CLI, and it is why this crate calls back into nothing: the
//! caller builds the observation, asks in here, and carries out the answer.
//!
//! Why the split is worth a crate rather than a module, from this repo's own
//! history: the fleet identity handshake was written twice, inline, and four bugs
//! came out of the divergence; the close-reason hole was fixed for `mount` and
//! survived in `pty` because nobody walked the other copy. A module boundary is not
//! decoration here, it is the thing that makes a whole class of bug unwritable. The
//! warm-hold machine below is the first proof: its ~95s re-dial cycle came from the
//! same rule living in two places under two names.
//!
//! `Conn` and `Link` moved here in issue #465 slice 3, as a `git mv` from
//! `cli/src/conn.rs`, together with the policy modules they own: `resilience`
//! (the stall ladder), `link_manager` (placement and warm-cutover decisions),
//! `local` (the loopback TCP transport) and `holepunch` (rung-2 STUN + UDP
//! punch). `identity` carries `resolve_peer_identity`, which operates on `Link`.
//! `l2::mux` carries the L2 wire vocabulary and the stream multiplexer, moved
//! out of `cli/src/l2.rs` in the next slice; its acceptor dial and live-session
//! cut go through `host::HostServices`, never the CLI.
//!
//! `recv` carries the host-free receive-side file mechanics lifted from
//! `cli/src/recv_files.rs`: the untrusted-name collision rule, the whole-file
//! digest, the `.part.meta` sidecar and the resumable-partial lifecycle, the
//! storage-failure vocabulary, the in-order `StdoutSink`, the `IncomingFile`
//! state, the whole-file verify and the confinement-safe `.part` open. It also
//! carries `recv::transfer_truth`, the host-free truth/decision half lifted
//! from `cli/src/transfer_truth.rs`: the resume
//! line, the partials a receive recorded and the ones actually kept, and the
//! sender-gone sentence. It also carries `recv::report`: the per-invocation
//! `RecvReport` (files, last refusal, outcome, `--json` object) that replaced
//! the CLI's process-global report state. The CLI re-exports them; what stays
//! there is the orchestration plus the host/UI adapters (`finalize_incoming`,
//! the inbox helpers, the rendered refusal, the exit-code mapping, and every
//! place a sentence is shown).
//!
//! What the crate still does NOT contain:
//! - the command surface (`send_cmd`, `recv_cmd`, the daemons, the roster UI):
//!   those decide what a person asked for and render it.
//! - anything that resolves a config directory, a `Paths`, or a keystore from
//!   the process environment. `host` defines the `LogSink` and `HostServices`
//!   traits the peer loop asks through, and the CLI implements them. `present`
//!   does the same for terminal state. One deliberate exception is
//!   `recv::store`, `recv::identity`, `recv::enrollment`, `recv::roster`,
//!   `recv::membership` and `recv::fleet_rv`: they read and write
//!   `devices.json`, the capability store, the identity sidecars, the overlay
//!   key, the roster files and the enrollment nonce/burn runtime, but every
//!   entry point is built from an explicit root/key/route path and nothing in
//!   them consults the environment.
//! Nothing here calls back into the CLI; the CLI depends on this crate.

#![cfg_attr(not(feature = "mesh"), doc = include_str!("mesh_disabled.md"))]

mod adoption;
pub mod access;
#[cfg(feature = "dispatch")]
pub mod access_session;
pub mod access_gate;
pub mod device_verdict;
/// The section and Details rows of a listed device: the one dependency-free
/// file the CLI, the core and the desktop list by (the desktop includes it
/// by path; the CLI and the core read it here).
#[path = "../../../cli/src/device_section.rs"]
pub mod device_section;
/// The facts a listed device's section is decided on, read one way for
/// every list (`device_listing::section_facts`).
pub mod device_listing;
pub mod access_store;
pub mod rules_view;
pub mod access_contract;
pub mod authkey_access;
pub mod own_enrol;
pub mod owner_ask;
pub mod conn;
pub mod consent;
pub mod control;
pub mod daemon_ctl;
pub mod link_end;
pub mod relay_cause;
pub mod route_kind;
pub mod warm_view;
pub mod device_name;
pub mod device_ref;
pub mod driver;
pub mod download_output;
pub mod exec_frame;
pub mod expose;
pub mod fd_limit;
#[cfg(feature = "mount-server")]
pub mod fs_at;
pub mod handoff;
pub mod holepunch;
pub mod host;
pub mod identity;
pub mod invitation;
pub mod l2;
/// Device names: the pure responder and its rules (used by the access store
/// without the `l3` feature).
pub mod dns;
pub mod share_name;
pub mod services_view;
/// Whether device names resolve system-wide here: the one verdict.
pub mod names_reach;
#[cfg(feature = "l3")]
pub mod l3;
pub mod lan_glue;
pub mod limits;
pub mod lockdown_remote;
pub mod served_procs;
pub mod wg_exchange;
pub mod link_arbiter;
pub mod link_manager;
pub mod liveness;
pub mod local;
#[cfg(feature = "mount-server")]
pub mod mount;
#[cfg(feature = "mount-server")]
pub mod mount_proto;
#[cfg(feature = "mesh")]
pub mod mesh;
pub mod owner_authority;
pub mod owner_actions;
pub mod owner_plan;
pub mod pair_host;
pub mod owner_words;
pub mod own_confirm;
pub mod petname;
pub mod present;
pub mod process;
pub mod recv;
pub mod refusal;
pub mod request_words;
pub mod removal;
pub mod resilience;
mod retry;
pub mod secret;
pub mod self_guard;
#[cfg(feature = "dispatch")]
pub mod send;
pub mod session;
pub mod shell;
pub mod login_account;
pub mod shell_gate;
#[cfg(feature = "ssh-server")]
pub mod ssh_server;
#[cfg(feature = "sim")]
pub mod sim;
pub mod sim_rt;
pub mod state_watch;
pub mod sync;
#[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
pub(crate) mod test_hooks;
mod warm;

/// A latency mark for the gates (`TUNLION_TEST_LATMARK`); nothing without
/// the `test-hooks` feature.
pub fn test_latmark(what: &str) {
    test_hooks::latmark(what);
}

pub use adoption::{
    AdoptSource, CodeAuthorityRefusal, CodeSession, CodeTransport, active_binding_matches,
    code_authority_check, match_adoption_source, peer_targetable,
};
pub use liveness::{RevokeRecheck, direct_permitted, ice_fallback_allowed, link_carries_for, link_dead_for, link_has_live_for};
pub use petname::{LinkPetname, link_petname};
pub use retry::schedule_retry;
pub use warm::{WarmBackoff, WarmHold};

#[cfg(test)]
mod access_lock_guard_tests;
