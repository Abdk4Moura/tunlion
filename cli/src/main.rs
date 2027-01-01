// tunlion, anywhere-to-anywhere P2P file transfer, CLI end.
//
// Speaks the exact same wire protocol as the browser app at
// https://tunlion.autumated.com: Socket.IO signaling, perfect-negotiation
// WebRTC, one-time pairing codes, and sid-framed chunk transfer with
// offset-based resume. A browser is a first-class peer: `tunlion send` can
// deliver straight to a phone with nothing installed on it.
//
//   tunlion send video.mp4 --code          mint a speakable one-time code
//   tunlion receive clever-lynx-63          claim it on the other machine
//   tunlion send ./dir --room demo         directories are tarred on the fly
//   tar c logs | tunlion send - --name logs.tar --code
//   tunlion receive -y --dir ~/Drops       auto-accept into a directory
//
// Failure-mode ledger: ../docs/cli-resilience.md, every resilience behavior
// in this file carries its ledger number (C1..C17 / F1..F4).

#[cfg(test)]
#[path = "../build_profile.rs"]
mod build_profile;
mod doc_commands;
mod codeentry;
mod owner_ceremony;
mod keys;
mod version_order;
mod identity_role;
mod armed;
mod ask_window;
mod access_ask;
mod authkey;
mod auth_keys;
mod access_target;
mod owner_sign;
mod grant_cmd;
// The windows' "Let someone in" plans; the CLI takes its default length from it.
#[allow(dead_code)]
mod let_in;
/// The section and detail rows of a listed device: the file the desktop and the core include too.
mod device_section;
mod grant_pick;
mod rules_cmd;
mod freeze_cmd;
mod own_device;
mod history_cmd;
mod ctl;
mod lan_doctor;
mod lan_send;
/// Plain code pairing over the LAN, and the one-winner code state.
mod lan_pair;
/// Turning lockdown off: the owner's approval from a person at this device.
mod lockdown_off;
mod owner_ask_api;
mod phone_ask;
mod pair_code;
mod subnet_forward;
mod diag;
use filament_transport::direct;
mod doctor;
/// `tunlion ephemeral`: join-key delegation for ephemeral devices, pre-authorized
/// self-enrollment, and delegated principal ceiling enforcement.
mod ephemeral;
mod fleet;
use filament_fleet::session as fleet_session;
// The byte-moving mechanics now live in their own crate: out-of-order range
// reassembly, the untrusted-name reduction, and the short-write-safe positional
// write. None of it has any opinion about how a peer was found, which is exactly
// why it could leave this file.
use filament_transfer::{
    pwrite_at, record_range, safe_incoming_name, 
};
mod enrollment_review;
mod fleet_renewal;
mod exit_route;
mod exec_recv;
mod exec_send;
mod exec_warm;
mod sync_cmd;
/// `tunlion expose`: publish a local port on the L3 overlay. The CLI/config side
/// is portable; the daemon listeners (Exposer) are Linux-gated with L3.
mod expose;
mod holepunch;
// Multi-device user identity lives in the standalone `filament-id` crate; alias
// it as `identity` so every `crate::identity::…` / `identity::…` call site keeps
// resolving unchanged.
pub(crate) use filament_id as identity;
mod interact;
mod l2;
/// What a running `forward` shows: the live status panel at a terminal,
/// collapsed plain lines elsewhere.
mod forward_view;
mod proxy_state;
mod mount;
mod mount_proto;
#[cfg(any(target_os = "linux", all(target_os = "macos", feature = "mount-macos")))]
mod mount_fuse;
#[cfg(all(target_os = "windows", feature = "mount-windows"))]
mod mount_winfsp;
mod backup;
mod capability;
// The transport ladder now lives in filament-transport. Aliased so every
// `net::` / `direct::` call site in the CLI reads unchanged.
use filament_transport::net;
mod overlay;
mod platform;
// PAKE first-pairing lives in the standalone `filament-pair` crate; alias it as
// `pake` so every `crate::pake::…` call site keeps resolving unchanged.
pub(crate) use filament_pair as pake;
mod pake_ceremony;
mod ping;
mod sdnotify;
/// Stopping the daemon for real, and naming who holds its election.
mod daemon_stop;
/// What status and doctor say about the running daemon beyond a live pid.
mod daemon_health;
/// The daemon's signaling link: re-dial policy, log collapse, reported health.
mod signaling_health;
mod signed_requests;
/// What to say when a paired device was reset and came back under a new key.
mod reset_hints;
// The wire vocabulary and its pure decisions now live in their own crate. Kept
// under the `protocol::` name so every call site reads unchanged.
use filament_proto as protocol;
mod resilience;
mod link_manager;
mod session;
/// Receive-file leaf helpers (assembly, resume, whole-file verification).
/// Daemon control-socket + warm-reuse handlers, lifted out of this file.
mod daemon_ctl;
/// Certificate-renewal + join-key enrolment lifecycle handlers.
/// Peer-identity proof/expose lifecycle handlers.
mod identity_lifecycle;
/// `tunlion enroll` and its shared helpers.
mod enrollment;
/// `tunlion introduce` / `tunlion depart`.
mod membership;
mod mesh_name;
/// `tunlion pair` and its pair-specific helpers.
mod pair_cmd;
/// One spelling rule for device names, and the forgiving lookup.
mod device_names;
mod preconnect;
mod access_ui;
mod temporary_session;
mod access_end;
mod folder_access;
mod terminal_access;
#[cfg(test)]
use pair_cmd::invitation_not_a_code_msg;
/// `tunlion up` / `tunlion logs`.
mod up_logs;
/// `tunlion add --for`.
mod add_for;
/// `tunlion recv`, the receive-side event loop.
mod recv_cmd;
mod recv_ports;
mod recv_lifecycle;
use recv_cmd::recv_cmd;
/// `tunlion send`.
mod send_cmd;
mod send_warm;
/// `tunlion send`'s source checks: refuse what cannot be read before offering.
mod send_source;
/// `tunlion send --json`: progress event lines ahead of the result object.
mod send_progress;
/// `tunlion send --json`: the result object.
mod send_report;
/// What a one-shot `tunlion receive` stored or refused, its exit, and `--json`.
mod recv_report;
/// Corrupt state files are an error naming the file, never "empty".
mod state_files;
mod transfer_history;
/// What `send` says, and how long it waits, when its receiver goes away.
mod send_liveness;
mod send_redial;
/// What a transfer says about itself when it resumes, streams or loses its
/// peer: the pure decisions and sentences, kept testable.
mod transfer_truth;
/// The CLI dispatch table.
mod dispatch;
use dispatch::async_main;
/// Bare-argument routing and the first-screen actions.
mod first_screen;
pub(crate) use first_screen::{classify_bare_token, first_screen_actions};
/// `tunlion update`.
mod update_cmd;
pub(crate) use update_cmd::update_cmd;
/// `tunlion restart`: stop the daemon and start it again the way it was running.
mod restart;
pub(crate) use restart::restart_cmd;
mod owner_proof;
mod pending_view;
/// Roaming owner keys: a security key or a phone, usable from any device.
mod roaming;
/// The macOS Touch ID owner key (a Secure Enclave passkey behind Touch ID).
mod touchid;
/// The bytes of the Touch ID helper that its pinned digest covers.
mod touchid_digest;
/// The bytes of the security key helper that its pinned digest covers.
mod fido_digest;
/// Device lookups and views.
mod device_view;
pub(crate) use device_view::{devices_store, devices_store_v2, cert_for_key, device_name_for_pub, device_cert_revoked, record_is_revoked, devices_find_by_device_pub, devices_sweep_lapsed, devices_touch, device_countdown, device_entries};
#[cfg(test)]
pub(crate) use device_view::devices_touch_at;
/// Mount planning/implementation and reset.
mod mount_cmd;
pub(crate) use mount_cmd::{reset_cmd, resolve_mount_plan};
#[cfg(any(target_os = "linux", all(target_os = "macos", feature = "mount-macos"), all(target_os = "windows", feature = "mount-windows")))]
pub(crate) use mount_cmd::mount_fuse_cmd;
/// Fleet helpers and mesh housekeeping.
mod fleet_support;
/// Forget and revoke, in effect in the running daemon.
mod revocation_live;
/// Used invitations, kept on disk apart from any device record.
mod invite_burn;
pub(crate) use fleet_support::{apply_reconfigure, fleet_indexed_name, fleet_share_root, sweep_lapsed};
/// Identity creation, joining and the state behind them.
mod identity_flow;
pub(crate) use identity_flow::{join_cmd, local_device_cert, open_enrollment};
#[cfg(test)]
pub(crate) use identity_flow::principal_from_records;
/// The inspect commands and their state helpers.
mod status_cmd;
pub(crate) use status_cmd::{detach_up, delegated_device_state, mesh_enrolment, requests_cmd, restart_detached, status_cmd, tour_cmd};
/// Identity, principal and capability state helpers.
mod identity_state;
pub(crate) use identity_state::{capability_list_summary, cert_revoked_for, certify_local_device, effective_principal_deadline, mark_lapsed_now, mint_capability, persisted_principal_for_cert, principal_ceiling_for, require_known_device, revoke_recheck_interval, sanitize_device_name, set_device_cert_revoked, set_device_revoked};
/// Session, daemon and mount runtime helpers.
mod runtime_support;
pub(crate) use runtime_support::{add_pending_request, is_light_command, next_ev, read_owner_only_file, recover_identity, resolve_for_kind, spawn_session_pumps, stop_managed_service};
#[cfg(any(target_os = "linux", all(target_os = "macos", feature = "mount-macos"), all(target_os = "windows", feature = "mount-windows")))]
pub(crate) use runtime_support::unmount_fuse;
/// L2 allow/open policy (the pure rules live in `filament_peerloop::l2::policy`;
/// this module keeps the allowlist file loader).
mod l2_policy;
mod login_target;
mod membership_confirm;
/// Owner-only files, pidfile and small parsers.
mod file_io;
pub(crate) use file_io::{parse_invitation, parse_mint_ttl, pidfile, read_owner_only_fd, write_owner_only_fd, write_owner_only_file, write_pidfile};
/// Shared limits, wire constants and small types.
mod shared_defs;
pub(crate) use shared_defs::{DEFAULT_SERVER, DeadlineClock, FLEET_LINK_NAME, FORCE_INTERACTIVE, MAX_ATTEMPTS, MAX_PENDING, MAX_VERIFY_FAILS, MountPlan, NO_INTERACTIVE, NO_RELAY, PRINCIPAL_STATE_LAPSED, PRINCIPAL_STATE_REVOKED, PartMeta, PendingRequest, REJOIN_WINDOW, REPO, REQUEST_TTL_SECS, RecvState, STALL_MAX_REPAIRS, SendOutcome, ServiceManager, TtyGuard, VERIFY_PROBE_SID};
#[cfg(test)]
pub(crate) use shared_defs::HEAD_BYTES;
/// Shell authority helpers and daemon/service probes.
mod shell_support;
pub(crate) use shell_support::{daemon_alive, daemon_running, service_manager_for_pid, shell_argv, shell_root_note};
/// The single shell gate shared by pty-open and exec-open.
/// Precise shell-class refusal codes and the remedy each one implies.
mod refusal;
#[cfg(test)]
pub(crate) use shell_support::service_manager_for_cgroup;
/// Hashing, time and randomness primitives.
mod crypto_atoms;
/// Policy gates.
mod policy;
pub(crate) use policy::{cancelled, interactive_allowed, quiet_exit_window, relay_banner, relay_forbidden};
pub(crate) use crypto_atoms::{chrono_now, fresh_secret, head_hash, hmac_sha256, link_nonce, sha256_hex};
/// What a known device may do here, as the access engine answers it.
mod device_access;
mod access_book;
mod daemon_view;
mod listing_snapshot;
mod names_doctor;
use platform::install_system_service;
/// The devices.json substrate: load, atomic upsert, locked mutation.
mod devices_store;
pub(crate) use devices_store::{
    devices_upsert_atomic, upsert_peer_record, with_devices_mut,
};
#[cfg(test)]
use identity_lifecycle::{VOUCH_CERT_SCOPE, principal_after_liveness, update_peer_identity};
use identity_lifecycle::{
    PROVEN_CHALLENGE_DEADLINE, clear_provisional_identity,
    issue_proven_challenge_and_hold, load_provisional_identity,
    respond_to_identity_challenge, store_provisional_identity,
};
// Still reached from this crate root by recv_cmd; it is the crate's resolver
// re-exported by identity_lifecycle, so it stays visible here.
pub(crate) use identity_lifecycle::resolve_peer_identity;
// Every handler exists on every target. Call sites stay byte-identical to the
// monolith.
use daemon_ctl::{DaemonMounts, WarmPtys, handle_warm_req, sshd_listening};
use daemon_ctl::{
    PendingBootstraps, complete_warm_bootstrap, handle_list_mounts, handle_list_warm,
    handle_mount, handle_mount_health, handle_unmount, handle_warm_bootstrap,
    reap_warm_bootstraps,
};
mod recv_files;
/// No blocking file IO on a runtime worker in the daemon (a source scan).
#[cfg(test)]
mod blocking_io_guard_tests;
#[cfg(test)]
use recv_files::unique_path;
#[cfg(test)]
use recv_files::full_hash;
use recv_files::{
    IncomingFile, safe_create_part, safe_resume_part,
    verify_incoming,
};
/// Connection state lifted out of this file (slice 1a of the decomposition):
/// the peer-link record, presence, the resilience/warm-hold bookkeeping, and
/// the pure decisions over them. `Conn`/`impl Conn` still live here.
mod conn;
/// The CLI's implementations of `filament-peerloop`'s host traits, so the
/// peer-loop state asks the host through injected interfaces rather than
/// importing its functions. See `crates/filament-peerloop/src/host.rs`.
mod host_impl;
pub(crate) use conn::Conn;
use conn::{AdoptSource, Presence, Rung};
/// These names' last non-test user was the `impl Conn` that moved into `conn.rs`;
/// this file's own tests still exercise them, so import them for test builds only.
#[cfg(test)]
use conn::{
    active_binding_matches, link_dead_for, link_has_live_for, match_adoption_source,
    upgrade_principal,
};
mod set_menu;
mod settings;
mod transport_context;
/// L3 TUN data plane (serve_tun). Linux-only: it uses /dev/net/tun + TUNSETIFF,
/// which macOS (also `unix`) lacks, so gate on `target_os`, not `unix`.
#[cfg(l3)]
mod tun;
/// L3 overlay manager (routes IP packets across peer links); Linux-only.
#[cfg(l3)]
mod l3;
#[cfg(l3)]
mod l3_state;
#[cfg(l3)]
mod wg;
mod shutdown;
mod sshkeys;
#[cfg(test)]
mod no_system_ssh_tests;
mod local;
mod ui;
mod render;
mod style;
mod fleet_ui;

use anyhow::{bail, Result};
use net::{Ev, Transport};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{IsTerminal};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

/// Positional write at an absolute offset, used by concurrent spawn_blocking
/// writer tasks for out-of-order multi-stream reassembly (no seek, atomic per
/// call). Cross-platform: `FileExt::write_at` on Unix, `seek_write` on Windows —
/// both write at `offset` without moving the shared handle's cursor.
// MUST write the ENTIRE buffer. A positional write (pwrite/seek_write) is allowed to
// write FEWER bytes than requested; the old code did `file.write_at(buf, offset)` and the
// caller discarded the returned count, so a short write left a gap while `received`
// advanced by the full length — a silent per-file corruption the whole-file digest then
// caught as a failed transfer (measured ~44% on direct-QUIC, ~88% on DataChannel for large
// files). Loop until the whole buffer lands; return Err on a real failure so the caller
// can react instead of silently dropping bytes.

/// How long a peer that vanished WITHOUT announcing it (no `brb`) is waited
/// for. 25 s, the bound a sender already gives a receiver that was killed
/// mid-transfer: a signaling blip reconnects well inside it, and a process that
/// was killed is not coming back, so waiting longer only delays the honest
/// answer (a receiver whose sender was SIGKILLed used to wait ~96 s). A peer
/// that said `brb` gets its declared window instead (see `on_peer_left`).
pub(crate) const REJOIN_UNWARNED_DEFAULT: Duration = Duration::from_secs(25);

fn rejoin_unwarned() -> Duration {
    std::env::var("TUNLION_REJOIN_SECS") // test knob (gate 15)
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(REJOIN_UNWARNED_DEFAULT)
}

/// Test/injection hooks, env-gated fault injectors used ONLY by the resilience
/// gates (runner/sim/*) to drive deterministic failure modes. They are compiled
/// in ONLY under `--features test-hooks`; a default/release build strips them
/// entirely (no env reads, no injection logic in the shipped binary). Each hook
/// has a `not(feature = "test-hooks")` twin that returns the production value
/// (the no-hook path), so the surrounding real logic compiles and behaves
/// EXACTLY as if the hook were absent. See cli/Cargo.toml [features].test-hooks.
#[cfg(feature = "test-hooks")]
mod test_hooks {
    /// Temporary-access browser gate: a shorter claim window, so the time
    /// limit that counts from its end can be reached inside a CI step.
    pub fn claim_window_secs() -> Option<u64> {
        std::env::var("TUNLION_TEST_CLAIM_WINDOW_SECS").ok().and_then(|v| v.parse().ok())
    }
    /// gate 17b: connect but never send our SPAKE2 element so the ceremony budget fires.
    pub fn pair_stall() -> bool {
        std::env::var("TUNLION_TEST_PAIR_STALL").is_ok()
    }
    /// identity-expose gates: drop the first N pairing identity-expose
    /// frames this process would send (`all` drops every one), so the
    /// re-send, and the honest failure when nothing arrives, run on a real
    /// relay. Counts calls: each call is one send attempt.
    pub fn drop_identity_expose() -> bool {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SENT: AtomicUsize = AtomicUsize::new(0);
        let n = SENT.fetch_add(1, Ordering::Relaxed);
        match std::env::var("TUNLION_TEST_DROP_IDENTITY_EXPOSE").ok().as_deref() {
            Some("all") => true,
            Some(v) => v.parse::<usize>().is_ok_and(|drop| n < drop),
            None => false,
        }
    }
    /// P1: force every WebRTC link relay-only (models a hard-NAT peer).
    pub fn webrtc_relay_only() -> bool {
        std::env::var("TUNLION_TEST_WEBRTC_RELAY_ONLY").map(|v| v == "1").unwrap_or(false)
    }
    /// L3-over-relay gate: refuse the rung-1 direct-QUIC path even for a daemon.
    /// `direct_ok_for` forces direct ON for any long-lived acceptor (anti-glare),
    /// which is right in production and makes the DataChannel data path
    /// unreachable on a single box, so it cannot otherwise be exercised.
    pub fn no_direct() -> bool {
        std::env::var("TUNLION_TEST_NO_DIRECT").map(|v| v == "1").unwrap_or(false)
    }
    /// gate 11b: hold each chunk briefly so a transfer is still FLOWING when the
    /// gate's second receiver rejoins.
    ///
    /// 11b asserts that a same-uid reconnect does not tear down a live transfer,
    /// which requires the transfer to still be live when the reconnect lands. It
    /// waits for 8 MB of an 80 MB file, but that file moves at ~96 MB/s on CI, so
    /// the whole thing finishes in under a second and the reconnect arrives after
    /// the fact. The gate then fails on a FAST machine, which is why it flips run
    /// to run. Same problem, and same remedy, as `pair_stall` for gate 17b.
    pub fn transfer_stall_ms() -> u64 {
        std::env::var("TUNLION_TEST_TRANSFER_STALL_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }
    /// gate 18b: revert the mode-B post-completion drop to reconnect-always.
    pub fn disable_modeb_drop() -> bool {
        std::env::var("TUNLION_TEST_DISABLE_MODEB_DROP").is_ok()
    }
    /// #28: revert the deferred peer-left drop to unconditional-drop.
    pub fn no_defer() -> bool {
        std::env::var("TUNLION_TEST_NO_DEFER").is_ok()
    }
    /// #28: synthesize a peer-left for the active sid once N file-data bytes are sent.
    pub fn inject_peer_left_at() -> Option<u64> {
        std::env::var("TUNLION_TEST_INJECT_PEER_LEFT").ok().and_then(|v| v.parse::<u64>().ok())
    }
    /// signaling-drop gate: revert the daemon acceptor to the no-outer-loop path.
    pub fn no_signaling_reconnect() -> bool {
        std::env::var("TUNLION_TEST_NO_SIGNALING_RECONNECT").is_ok()
    }
    /// shutdown-hang gate: deterministically reproduce the multi-link shutdown
    /// hang by WEDGING the event loop forever (simulating a peer transport whose
    /// inline write never returns). With the wedge active, the graceful
    /// Ev::Interrupted is never processed; only the signal-owned force-exit
    /// watchdog can still terminate the process. Proves the A/B: a build whose
    /// watchdog is defeated hangs to the systemd timeout, the shipped one exits
    /// within the bounded grace.
    pub fn wedge_loop_on_shutdown() -> bool {
        std::env::var("TUNLION_TEST_WEDGE_LOOP").is_ok()
    }
    /// warm-standby gate: churn surviving links after completion to force the C4 flap.
    pub fn churn_after_complete() -> bool {
        std::env::var("TUNLION_TEST_CHURN_AFTER_COMPLETE").is_ok()
    }
    /// gate 18: drop the file-end control frame so the completion sweep must finalize.
    pub fn drop_file_end() -> bool {
        std::env::var("TUNLION_TEST_DROP_FILE_END").is_ok()
    }
    /// gate 18: drop a peer-left event so the quiet-exit fallback is exercised.
    pub fn drop_peer_left() -> bool {
        std::env::var("TUNLION_TEST_DROP_PEER_LEFT").is_ok()
    }
    /// gate 18: the sender vanishes once its file is delivered: it stops
    /// there, sending nothing more and closing nothing (a power loss).
    pub fn silent_after_delivery() -> bool {
        std::env::var("TUNLION_TEST_SILENT_AFTER_DELIVERY").is_ok()
    }
    /// P4 silent-data-loss gate: the receiver finalizes the file INTACT but
    /// suppresses the outbound `delivery-ack`, faithfully simulating an ack that
    /// never reaches the sender on an otherwise-healthy link (the black-hole-on-
    /// the-ack case). The sender must then re-probe and end UNCONFIRMED, never a
    /// false "delivered + verified". Distinct from corrupt-recv (which drives the
    /// re-request loop): here the bytes are whole, only the ack is withheld.
    pub fn suppress_delivery_ack() -> bool {
        std::env::var("TUNLION_TEST_SUPPRESS_ACK").is_ok()
    }

    /// BUG-ACKLOSS reproducer (test-only): `TUNLION_TEST_PREMATURE_CLOSE=1` tears
    /// the link DOWN at the exact moment the delivery-ack is due, so the ack never
    /// reaches the sender and the sender's transport observes ApplicationClosed(0,"").
    /// QUIC has no flush-on-close (RFC 9000 s10.2), so this is precisely the
    /// self-inflicted teardown race the multi-stream push otherwise hit only ~1-in-5
    /// on 10GB cross-machine transfers -- made DETERMINISTIC on a 1MB localhost
    /// transfer. The sender then sits in AWAIT_ACK on a dead link (the corpse
    /// cascade). Models `premature_close` in proofs/transport_lifecycle_model.py.
    /// No-op on default/release (compiled out). `=1` fires on EVERY completion;
    /// `=once` fires exactly once then falls through to a normal ack -- so an `up`
    /// daemon receiver (which stays alive) can be re-dialed and RECOVER (deliver on
    /// the second attempt) instead of looping drop -> re-dial -> drop. The latch is
    /// a process-global AtomicBool, mirroring corrupt_once.
    pub fn premature_close_after_ack() -> bool {
        matches!(std::env::var("TUNLION_TEST_PREMATURE_CLOSE").as_deref(), Ok("1") | Ok("once"))
    }
    static PREMATURE_FIRED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub fn premature_close_once() -> bool {
        std::env::var("TUNLION_TEST_PREMATURE_CLOSE").as_deref() == Ok("once")
    }
    pub fn premature_already_fired() -> bool {
        PREMATURE_FIRED.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub fn premature_mark_fired() {
        PREMATURE_FIRED.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// daemon-survival gate (14c): `TUNLION_TEST_FAIL_ADOPT=<n>` makes the
    /// first n peer adoptions fail the way an ICE-config timeout does, so the
    /// gate can prove a per-peer failure never ends the `up` daemon and that
    /// the next attempt still connects. The count is a process-global latch.
    static FAIL_ADOPT_USED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    pub fn fail_adopt() -> bool {
        let Some(n) = std::env::var("TUNLION_TEST_FAIL_ADOPT")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
        else {
            return false;
        };
        FAIL_ADOPT_USED
            .fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |used| (used < n).then_some(used + 1),
            )
            .is_ok()
    }
    /// Chaos fault: a send's warm link (the daemon's link it rides) dies
    /// between the send adopting it and the send's first write on it, the
    /// race #773 fixed (a LAN link reset in the same second a warm send
    /// adopted it). `TUNLION_TEST_WARM_LINK_DIES_AT_FIRST_WRITE=1` makes the
    /// first write of this process's first warm link find the link dead, once:
    /// the daemon's control connection is closed and the write fails as a
    /// dead link's does. The window is a few microseconds in the wild, so a
    /// network fault cannot aim at it. Recovery is by design: the send drops
    /// the link and asks the daemon for its repaired one, or dials its own.
    pub fn warm_link_dies_at_first_write() -> bool {
        static FIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        std::env::var("TUNLION_TEST_WARM_LINK_DIES_AT_FIRST_WRITE").as_deref() == Ok("1")
            && !FIRED.swap(true, std::sync::atomic::Ordering::SeqCst)
    }
}

/// Production twins of the test hooks: each returns the no-hook value so the real
/// logic is byte-for-byte the shipped behavior when `test-hooks` is off.
#[cfg(not(feature = "test-hooks"))]
mod test_hooks {
    #[inline] pub fn claim_window_secs() -> Option<u64> { None }
    #[inline] pub fn pair_stall() -> bool { false }
    #[inline] pub fn drop_identity_expose() -> bool { false }
    /// No stall in a build without test hooks: the send loop is untouched.
    #[inline] pub fn transfer_stall_ms() -> u64 { 0 }
    #[inline] pub fn webrtc_relay_only() -> bool { false }
    #[inline] pub fn disable_modeb_drop() -> bool { false }
    #[inline] pub fn no_defer() -> bool { false }
    #[inline] pub fn inject_peer_left_at() -> Option<u64> { None }
    #[inline] pub fn no_signaling_reconnect() -> bool { false }
    #[inline] pub fn wedge_loop_on_shutdown() -> bool { false }
    #[inline] pub fn churn_after_complete() -> bool { false }
    #[inline] pub fn drop_file_end() -> bool { false }
    #[inline] pub fn drop_peer_left() -> bool { false }
    #[inline] pub fn silent_after_delivery() -> bool { false }
    #[inline] pub fn suppress_delivery_ack() -> bool { false }
    #[inline] pub fn premature_close_after_ack() -> bool { false }
    #[inline] pub fn premature_close_once() -> bool { false }
    #[inline] pub fn premature_already_fired() -> bool { false }
    #[inline] pub fn premature_mark_fired() {}
    #[inline] pub fn fail_adopt() -> bool { false }
    #[inline] pub fn warm_link_dies_at_first_write() -> bool { false }
}




/// Whether the flags alone rule out every question this run could ask.
///
/// `--yes` on `join` is in this set (#925). The person or agent holding a code
/// or an invitation decided by running the command, so the join takes the
/// answers a script gets: it joins without "Press Enter to join", and it does
/// not install a background service it was not asked for. On a terminal it
/// used to stop at "Keep this device reachable...?", which hangs once output is
/// redirected. Every other prompt a join can reach already has a script answer,
/// so this adds no new path: a `--yes` join is the `</dev/null` join.
pub(crate) fn opts_out_of_prompts(cli: &Cli) -> bool {
    cli.no_interactive || cli.json || (cli.yes && matches!(cli.cmd, Some(Cmd::Join { .. })))
}

/// App-wide UI capability resolved once from flags + env. Controls how every
/// command renders: interactive vs steer, human vs JSON, color vs plain.
pub struct UiCapability {
    pub interactive: bool,
    pub json: bool,
    pub yes: bool,
    pub color: bool,
}

impl UiCapability {
    pub(crate) fn from_cli(cli: &Cli) -> Self {
        let interactive = std::io::stdin().is_terminal()
            && !opts_out_of_prompts(cli)
            && std::env::var_os("TUNLION_NONINTERACTIVE").is_none();
        let color = match cli.color.as_deref() {
            Some("always") => true,
            Some("never") => false,
            _ => std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        };
        UiCapability { interactive, json: cli.json, yes: cli.yes, color }
    }

    pub fn confirm(&self, action: &str) -> Result<()> {
        if self.yes { return Ok(()); }
        if self.interactive {
            // #208: a confirmation should cost ONE keypress, not a key and an
            // Enter. On a TTY read a single key with crossterm (raw mode); bare
            // Enter takes the capitalised default (N). Scripts/pipes keep the
            // line-reading path below, so `echo y | tunlion ...` is unchanged.
            if std::io::stdin().is_terminal() {
                use crossterm::event::{read, Event, KeyCode, KeyEvent, KeyModifiers};
                use std::io::Write as _;
                eprint!("{action} [y/N] ");
                let _ = std::io::stderr().flush();
                // #208: read ONE key with crossterm in raw mode; bare Enter takes
                // the capitalised default (N). The guard restores the terminal on
                // every path, including a panic.
                let _guard = crate::codeentry::RawGuard::enable().ok();
                let answer = match read() {
                    Ok(Event::Key(KeyEvent { code: KeyCode::Char('y'), modifiers: KeyModifiers::NONE, .. }))
                    | Ok(Event::Key(KeyEvent { code: KeyCode::Char('Y'), modifiers: KeyModifiers::NONE, .. })) => true,
                    Ok(Event::Key(KeyEvent { code: KeyCode::Char('c'), modifiers: KeyModifiers::CONTROL, .. })) => false,
                    _ => false,
                };
                drop(_guard);
                if !answer {
                    anyhow::bail!("cancelled");
                }
            } else {
                let line = prompt_line(&format!("{action} [y/N] ")).unwrap_or_default();
                if !matches!(line.to_ascii_lowercase().as_str(), "y" | "yes") {
                    anyhow::bail!("cancelled");
                }
            }
        } else {
            // "to" belongs here, not in the callers. `action` is also the
            // interactive prompt ("shut down the daemon [y/N]"), where an
            // infinitive would read wrong, so one string is being asked to fit
            // two grammars and only this side needs the particle. Without it
            // every caller is ungrammatical in exactly one of the two modes:
            // "refusing shut down the daemon", "refusing include deliberate
            // remote authority in this invitation ceiling".
            anyhow::bail!("refusing to {action} without --yes (non-interactive)");
        }
        Ok(())
    }
}


fn interactive_requested() -> bool {
    FORCE_INTERACTIVE.load(std::sync::atomic::Ordering::Relaxed)
}





/// Gate-18 Mode B: the single predicate that decides whether a stuck/lost link
/// should be DROPPED (transfer is complete; nothing left to fetch) rather than
/// reconnected. Pulled out as a pure function so the gate-2 / gate-11c fence
/// (mid-transfer links must NEVER be dropped) is unit-testable without a live
/// WebRTC peer. The recv loop computes `conn.recv_done` from exactly this each
/// tick; `on_stuck` then reads the flag.
///
/// The pure file-transfer decisions `recv_transfer_done` and `decide_ack_fallback`
/// (+ the `AckFallback` enum) now live in `protocol.rs` (the Rust mirror of the JS
/// net/protocol layer); the send/recv loops call `protocol::...`.

/// Bug 5: after repeated stuck-while-connecting on establishment, the user has
/// no clue WHY. The dominant single-host cause is a browser publishing mDNS
/// (`*.local`) ICE candidates the CLI can't resolve when both ends share one
/// machine, the candidate pair never nominates and the link wedges silently.
/// Print this hint at most once per command. `shown` is the caller's one-shot
/// latch so the hint never repeats and never fires on a normal first blip.
fn maybe_hint_local_wedge(shown: &mut bool) {
    if *shown {
        return;
    }
    *shown = true;
    // Debug-level: this names a BROWSER setting (chrome://flags), and the
    // terminal-to-terminal case it fired in at normal verbosity has no browser.
    ui::debug(&ui::paint(
        ui::Tone::Dim,
        "  still can't connect, if both ends are on the SAME machine, a browser's \
         mDNS (.local) ICE candidates can block this; try a different network path, \
         or disable mDNS ICE in the browser (chrome://flags → \"Anonymize local IPs\").",
    ));
}

/// The clap command surface.
mod cli_def;
/// The documented exit codes and the one place a failure is reported.
mod exit_codes;
pub(crate) use cli_def::{Cli, Cmd, DevicesAction, IdAction};
mod demo;
mod skill;
mod api_types;
#[cfg(test)]
mod api_types_tests;
mod requests_report;
mod daemon_version;
#[cfg(test)]
pub(crate) use cli_def::EXAMPLES;

/// Looks like a speakable CODE of the shape `word-word-DIGITS` (3 segments: two
/// lowercase words then a numeric trailing group of >= 2 digits). BOTH a minted
/// transfer code (`adj-animal-NNN`, 3-digit) and a minted pairing code
/// (`adj-animal-NNNN`, 4-digit) now share this shape, the pairing-vs-transfer
/// HINT is by trailing-number WIDTH (see `looks_like_pake_code`), not segment
/// count. This is the claimable-code structural test (used by the `up` prompt).
use filament_pair::is_code_shape as regex_lite_code;

/// The trailing numeric group's width (digit count), or 0 if the last segment
/// isn't all digits. The pairing-vs-transfer hint keys off this: minted pairing
/// nameplates are 4-digit; minted transfer codes are 3-digit.
fn trailing_num_width(s: &str) -> usize {
    match s.rsplit('-').next() {
        Some(t) if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) => t.len(),
        _ => 0,
    }
}

/// ADVISORY hint that a typed code is a PAIRING code (vs a one-time transfer
/// code). Both are now `word-word-DIGITS`; the only structural difference is the
/// trailing-number WIDTH, a 4-digit nameplate is what `tunlion pair` / the
/// browser "create code" mints, whereas a transfer code ends in 3 digits. This
/// is UX-only, it NEVER authenticates (PAKE/SPAKE2 does), so it's safe to be
/// approximate; a mismatch still fails LOUDLY with the right next command.
fn looks_like_pake_code(s: &str) -> bool {
    regex_lite_code(s) && trailing_num_width(s) >= 4
}

/// STEERING (min-strength floor): count the WORD tokens in a normalized password,
/// maximal runs of >= 2 ASCII letters. A user-chosen password must contain at
/// least 2 such tokens. WHY: a minted 2-word code is ~12 bits and online
/// guessing is bounded by claim-burn + the 5/min rate-limit (≈1 guess per code,
/// no offline attack); a single word like `cat` falls below that floor. Digits
/// and 1-letter fragments don't count.
pub(crate) fn password_word_tokens(normalized_password: &str) -> usize {
    let mut tokens = 0;
    let mut run = 0;
    for c in normalized_password.chars() {
        if c.is_ascii_lowercase() {
            run += 1;
            if run == 2 {
                tokens += 1; // crossed the >=2-letter threshold
            }
        } else {
            run = 0;
        }
    }
    tokens
}

// --------------------------------------------------------------- utilities --

/// Persistent per-install identity (shared by every process using this
/// config dir). Lets a sender recognize, and never target, its OWN daemon
/// when both sit on the same pair-presence channels.
fn install_id() -> String {
    let p = crate::platform::Paths::config_path("device.id");
    if let Ok(id) = std::fs::read_to_string(&p) {
        let id = id.trim().to_string();
        if !id.is_empty() {
            return id;
        }
    }
    let id: String = fresh_secret()[..8].to_string();
    let _ = crate::platform::SecretFile::write_str(&p, &id);
    id
}

pub(crate) fn mk_uid(prefix: &str) -> String {
    // Test hook (gate 11): a pinned uid lets the harness exercise the
    // same-device-rejoined supersede path (C6). The cli-s-/cli-r- role prefix
    // must survive the override or same-role skip (C13) breaks.
    if let Ok(forced) = std::env::var("TUNLION_UID") {
        return format!("cli-{prefix}-{forced}");
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("cli-{prefix}-{}-{:x}{:x}", install_id(), std::process::id(), nanos)
}

/// Same install (our own daemon / another process of this device)?
pub(crate) fn is_self_uid(my_uid: &str, peer_uid: Option<&str>) -> bool {
    if std::env::var("TUNLION_UID").is_ok() {
        return false; // test hook pins uids; don't second-guess it
    }
    let id = install_id();
    let _ = my_uid;
    peer_uid.map(|p| p.contains(&format!("-{id}-"))).unwrap_or(false)
}

fn config_get(key: &str) -> Option<String> {
    crate::devices_store::store().config_value(key)
}

fn config_set(key: &str, value: &str) -> Result<()> {
    crate::devices_store::store().set_config(key, value)
}

pub(crate) fn display_name() -> String {
    display_name_of(crate::overlay::overlay_pubkey_bytes().ok().as_ref())
}

/// The name for the device whose key is `key` (none yet: no key is made to
/// find out), from the one maker (`device_name::my_name`): the name the owner
/// signed for it when it is one of the owner's devices (the name every other
/// device lists it by), else the configured name, else the host's, with the
/// key's suffix when the mesh could not serve the bare one.
///
/// Cheap on every path: the signed name comes from what this process already
/// holds (the daemon's view, the store it already opened, the daemon's own
/// store), never from opening the store, which a fresh command would pay for
/// (70-90 ms). Otherwise the configured name stands, and it is the last signed
/// name this device read ([`signed_name_read`] keeps the setting in step), so
/// a store that cannot answer now never turns this device into another name.
///
/// `TUNLION_NAME` stands in for the setting, as the help says, except over a
/// stored name that is the owner-signed one ([`SIGNED_NAME_MARK`]): that is
/// this device's name, and no environment variable renames it.
pub(crate) fn display_name_of(key: Option<&[u8; 32]>) -> String {
    let env = || std::env::var("TUNLION_NAME").ok().filter(|n| !n.trim().is_empty());
    let stored = config_get("name");
    let configured = match stored {
        Some(n) if config_get(SIGNED_NAME_MARK).as_deref() == Some(n.as_str()) => Some(n),
        stored => env().or(stored),
    };
    let signed = key.and_then(signed_name_held);
    filament_peerloop::device_name::my_name(
        signed.as_deref(),
        configured.as_deref(),
        &crate::platform::os_hostname().unwrap_or_default(),
        key,
    )
}

/// What a read of the owner-signed name of a device came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignedName {
    /// The owner named it (its `Enrol`, or the newest `Rename`).
    Named(String),
    /// The store answered: the owner has not named it (or there is no store).
    Unnamed,
    /// The store is there but did not answer (busy, unreadable): nothing is
    /// known, which is not "unnamed".
    NoAnswer,
}

/// The signed name of the device `key` from what this process already holds,
/// never opening the store. None: nothing held names it.
fn signed_name_held(key: &[u8; 32]) -> Option<String> {
    if let Some(v) = crate::daemon_view::get().filter(|v| v.me == *key) {
        return v.given_names.get(key).cloned();
    }
    let me = crate::overlay::existing_pubkey_bytes();
    crate::access_book::held_active_now(|ps| {
        filament_peerloop::access_store::owner_given_names(ps.store(), me.as_ref(), ps.local_state(), crate::identity::now_secs()).remove(key)
    })
    .flatten()
}

/// The owner-signed name of the device `key`, read from the store (opened if
/// need be): what `set name` shows and decides by. A read that names this
/// device keeps its `name` setting in step, so the setting is always the last
/// signed name this device knew ([`display_name_of`]'s fallback).
pub(crate) fn signed_name_read(key: &[u8; 32]) -> SignedName {
    let got = match crate::daemon_view::get().filter(|v| v.me == *key) {
        Some(v) => v.given_names.get(key).cloned().map_or(SignedName::Unnamed, SignedName::Named),
        None => {
            let me = crate::overlay::existing_pubkey_bytes();
            match crate::access_book::answer_active(|ps| {
                filament_peerloop::access_store::owner_given_names(ps.store(), me.as_ref(), ps.local_state(), crate::identity::now_secs()).remove(key)
            }) {
                None => SignedName::NoAnswer,
                Some(None) => SignedName::Unnamed,
                Some(Some(n)) => SignedName::Named(n),
            }
        }
    };
    if crate::overlay::existing_pubkey_bytes().as_ref() == Some(key) {
        match &got {
            SignedName::Named(n) => {
                if config_get("name").as_deref() != Some(n.as_str()) {
                    let _ = config_set("name", n);
                }
                if config_get(SIGNED_NAME_MARK).as_deref() != Some(n.as_str()) {
                    let _ = config_set(SIGNED_NAME_MARK, n);
                }
            }
            // Not named (a key-joined device, or no mesh): the stored name is
            // the person's own setting again.
            SignedName::Unnamed if config_get(SIGNED_NAME_MARK).is_some() => {
                let _ = config_set(SIGNED_NAME_MARK, "");
            }
            _ => {}
        }
    }
    got
}

/// The config key that records the owner-signed name [`signed_name_read`]
/// last stored as `name`: while the two agree, the stored name is the signed
/// one and `TUNLION_NAME` does not stand in for it ([`display_name_of`]).
pub(crate) const SIGNED_NAME_MARK: &str = "name-signed";

/// [`signed_name_read`] for this device, with no key made to find out.
pub(crate) fn own_signed_name() -> SignedName {
    match crate::overlay::existing_pubkey_bytes() {
        Some(k) => signed_name_read(&k),
        None => SignedName::Unnamed,
    }
}

/// The computed display name when nothing is configured: the short hostname
/// (`laptop`, not `robin@laptop.home.lan`). Kept separate so the settings
/// readout can show the true default.
pub(crate) fn default_display_name() -> String {
    own_name(None, crate::overlay::overlay_pubkey_bytes().ok().as_ref())
}

/// This device's name from the one maker, with this machine's host name.
fn own_name(configured: Option<&str>, key: Option<&[u8; 32]>) -> String {
    filament_peerloop::device_name::own_name(configured, &crate::platform::os_hostname().unwrap_or_default(), key)
}

/// Byte counts and rates for all transfer output, in binary units: the divisor
/// is 1024, so the labels are the IEC ones. It used to say KB/MB/GB over the
/// same divisor, which reads as decimal and understated every size and rate
/// (by about 7% at the GB scale).
///
/// Moved to `filament-peerloop::present` with the receive mechanics that render
/// bytes (`StdoutSink`); re-exported here so every `crate::human` call site
/// keeps resolving to the one implementation.
pub(crate) use filament_peerloop::present::human;






// ------------------------------------------------------- known devices (C12) --
// Persistent pairing: during a code-paired session, both sides exchange a
// 32-byte secret END-TO-END over the DataChannel (the server never sees it)
// and store it under a local nickname. Presence: subscribe with
// sha256("filament-pair:" + secret), the server learns only meeting points.
// Trust: an HMAC(secret) proof exchanged after connect, so the server cannot
// impersonate a known device. Full PAKE remains roadmap (ledger C15).

/// Should THIS acceptor session take the rung-1 direct-QUIC path (answer the
/// initiator's transport-offer instead of building a colliding WebRTC peer)?
///
/// True when the env gate is set (`direct_enabled`), OR this is the L2/ssh
/// acceptor (`l2_enabled`), OR this is the long-lived `up` daemon (`daemon`).
///
/// The daemon case is the anti-glare fix for a PLAIN `tunlion up` (no `--shell`,
/// no `TUNLION_L2`): two such daemons that are known devices to each other each
/// fire a KnownPeer for the other and each tries to be the WebRTC initiator. The
/// two offers collide (GLARE); the polite side drops and rebuilds as a responder,
/// the supersede churn loops ("appeared, connecting" repeatedly, "reconnecting...")
/// and never settles to one stable link. Answering the direct-QUIC dial instead is
/// sequential (one `direct_pending` per peer, one race, one link) and authenticated
/// by the pair-secret MAC, so it neither glares nor depends on cross-NAT ICE.
///
/// One-shot `send`/`recv`/`pair` pass `daemon=false` and so keep their WebRTC
/// default (`direct_enabled()` only): they are deliberately left unchanged.
fn direct_ok_for(daemon: bool, l2_enabled: bool) -> bool {
    #[cfg(feature = "test-hooks")]
    if test_hooks::no_direct() {
        return false;
    }
    direct::direct_enabled() || l2_enabled || daemon
}


// `devices_name_taken` lived here: the case-insensitive collision check that was
// written, documented, and never called, while the live check compared exactly.
// The behaviour it wanted now lives at the call site (see the `taken` closure in
// the device-record writer), so this is a genuine duplicate and goes. Kept in
// history because an unwired STRICTER check is not dead code, it is a bug, and
// deleting it before wiring the behaviour would have erased the evidence.

















/// The binding to SIGN outgoing `l3-announce` / `fleet-hello` with.
///
/// A direct-QUIC link exports one (RFC 5705). A DataChannel does not, so we use
/// the nonce the PEER chose: they will verify against what they sent. `None`
/// means the challenge has not completed yet and the caller must simply wait,
/// which is why every send site is inside an `if let`.
///
/// `fps` are this link's DTLS fingerprints (`link_fingerprints`); on a
/// DataChannel the nonce is folded together with them (`nonce_binding`).
fn out_binding(
    t: &Arc<dyn Transport>,
    pid: &str,
    theirs: &HashMap<String, Vec<u8>>,
    fps: Option<&(String, String)>,
) -> Option<Vec<u8>> {
    t.proof_exporter()
        .or_else(|| theirs.get(pid).and_then(|n| nonce_binding(t, fps, n)))
}

/// The binding to VERIFY an incoming `l3-announce` / `fleet-hello` against: our
/// own exporter value, or the nonce WE chose and sent to that peer (bound to
/// the DTLS fingerprints on a DataChannel).
fn in_binding(
    t: &Arc<dyn Transport>,
    pid: &str,
    ours: &HashMap<String, Vec<u8>>,
    fps: Option<&(String, String)>,
) -> Option<Vec<u8>> {
    t.proof_exporter()
        .or_else(|| ours.get(pid).and_then(|n| nonce_binding(t, fps, n)))
}

/// Turn a link-challenge nonce into the channel binding for a transport with
/// no RFC-5705 exporter.
///
/// A WebRTC DataChannel: `dtls_channel_binding(fps, nonce)`. A bare nonce there
/// let a party in two WebRTC sessions relay a sibling's challenge and response
/// and be admitted as that sibling; the fingerprint pair is what differs
/// between the two legs (pair-proof binds them for the same reason). `None`
/// while the fingerprints are unknown: the caller waits, it never falls back
/// to the bare nonce.
///
/// Any other exporter-less transport (the same-host `local-tcp` link) has no
/// DTLS session to bind to and keeps the bare nonce, as before.
fn nonce_binding(
    t: &Arc<dyn Transport>,
    fps: Option<&(String, String)>,
    nonce: &[u8],
) -> Option<Vec<u8>> {
    if t.as_any().is::<net::DataChannelTransport>() {
        let (a, b) = fps?;
        Some(overlay::dtls_channel_binding(a, b, nonce))
    } else {
        Some(nonce.to_vec())
    }
}

/// This link's DTLS fingerprints (ours, theirs), when it has a WebRTC peer.
async fn link_fingerprints(conn: &conn::Conn, pid: &str) -> Option<(String, String)> {
    let peer = conn.link(pid)?.peer.clone()?;
    peer.fingerprints().await
}

















/// The enrollment refusal for a prior record of the same device_pub, if any.
/// REVOKED is a decision and is not revivable by any fresh invitation; LAPSED
/// (an accident) revives. None means the enrollment may proceed.
fn enrollment_refusal(prior: &Value) -> Option<String> {
    let revoked = record_is_revoked(prior);
    if revoked {
        Some("this device was revoked; the owner must forget it there first (`tunlion devices` there lists it) before it can join again".to_string())
    } else {
        None
    }
}




fn local_device_cert_path() -> PathBuf {
    crate::platform::Paths::config_path("identity/device-cert.json")
}



/// The owner's other devices as the access store holds them: each enrolled
/// device with owner proof and not cut, under the name the owner gave it, else
/// its key name. The store says who is a member; no certificate does.
fn enrolled_device_names() -> Vec<(String, [u8; 32])> {
    use filament_peerloop::device_name::{display_names, Membership, NameFacts};
    let mut given = crate::device_names::given_names_here();
    let keys = crate::device_names::enrolled_members_here();
    let facts: Vec<NameFacts> = keys
        .iter()
        .map(|key| NameFacts {
            key: *key,
            signed: given.remove(key),
            record: None,
            link_said: None,
            membership: Membership::Owned,
            removed: false,
        })
        .collect();
    let mut names = display_names(&facts, &[]);
    keys.into_iter().filter_map(|key| names.remove(&key).map(|name| (name, key))).collect()
}

/// Pure in-memory merge with takeover guard, scope-aware anchor, single source of truth.
fn apply_peer_identity(arr: &mut Vec<Value>, name: &str, peer_cert: &identity::DeviceCert, scope: u8) -> Result<()> {
    identity::apply_peer_identity(arr, name, peer_cert, scope).map_err(|e| anyhow::anyhow!("{}", e))
}

















pub(crate) fn channel_of(secret: &str) -> String {
    let mut h = Sha256::new();
    // PROTOCOL LITERAL: frozen, do not rename (rendezvous channel derivation).
    h.update(b"filament-pair:");
    h.update(secret.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}


/// C20: the proof binds the pair secret to the DTLS session. uids are
/// order-normalized (direction-tagged by the prover's uid prefix) and BOTH
/// certificate fingerprints are mixed in sorted order, a channel MITM'd by
/// anyone (including the signaling server) has different fingerprints, so
/// the proof fails and auto-accept refuses.
pub(crate) fn proof_for(secret: &str, prover_uid: &str, a_uid: &str, b_uid: &str, fp1: &str, fp2: &str) -> String {
    let (lo, hi) = if a_uid < b_uid { (a_uid, b_uid) } else { (b_uid, a_uid) };
    let (f_lo, f_hi) = if fp1 < fp2 { (fp1, fp2) } else { (fp2, fp1) };
    hmac_sha256(
        secret.as_bytes(),
        // PROTOCOL LITERAL: frozen, do not rename (pair proof domain).
        format!("filament-proof2:{prover_uid}|{lo}|{hi}|{f_lo}|{f_hi}").as_bytes(),
    )
}


// ------------------------------------------------------------- daemon (C19) --

fn drop_dir(flag: Option<PathBuf>) -> PathBuf {
    flag.or_else(|| config_get("dir").map(PathBuf::from)).unwrap_or_else(default_drop_dir)
}

/// The built-in drop directory when nothing is configured. Shared with the
/// settings readout so it shows the true default.
pub(crate) fn default_drop_dir() -> PathBuf {
    drop_dir_under(&platform::Paths::home_dir())
}

/// `~/Tunlion`. Never `~/Filament`, even when it exists: that folder belongs
/// to filament, which can be installed beside tunlion on the same machine.
fn drop_dir_under(home: &Path) -> PathBuf {
    home.join("Tunlion")
}

#[cfg(test)]
mod drop_dir_tests {
    use super::drop_dir_under;

    #[test]
    fn the_drop_dir_is_tunlion_even_beside_a_filament_folder() {
        let home = std::env::temp_dir().join(format!("drop-dir-default-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(drop_dir_under(&home), home.join("Tunlion"));
        // filament's folder present: still ours, never theirs.
        std::fs::create_dir(home.join("Filament")).unwrap();
        assert_eq!(drop_dir_under(&home), home.join("Tunlion"));
        // Both present: still ours.
        std::fs::create_dir(home.join("Tunlion")).unwrap();
        assert_eq!(drop_dir_under(&home), home.join("Tunlion"));
        let _ = std::fs::remove_dir_all(&home);
    }
}


// Path confinement now lives in filament-transfer so the sync receiver and the
// other call sites test the same implementation. This re-export keeps the old
// `crate::path_within` path resolving; the canonical probe's remaining caller is
// the test module, which imports it directly.
pub(crate) use filament_transfer::path_bounds::path_within;



fn up_log() -> PathBuf {
    crate::platform::Paths::config_path("up.log")
}



/// Compare two executable paths the way daemon identity needs: symlinks
/// resolved, and the " (deleted)" suffix Linux appends to `/proc/<pid>/exe`
/// after an in-place binary upgrade ignored. Without the latter, upgrading the
/// binary under a running daemon reads as "not running" and starts a second
/// daemon, the very bug this check exists to prevent.
///
/// Windows has the same upgrade in another shape: a running .exe cannot be
/// replaced, so `tunlion update` (and the installer) rename it to
/// `tunlion.old` and put the new binary at `tunlion.exe`. The old daemon then
/// runs from `tunlion.old`, and `status`/`down` must still see it as this
/// install's daemon.
fn same_executable(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let s = p.to_string_lossy();
        let p = match s.strip_suffix(" (deleted)") {
            Some(t) => PathBuf::from(t),
            None => p.to_path_buf(),
        };
        if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("old")) {
            p.with_extension("exe")
        } else {
            p
        }
    };
    let (a, b) = (norm(a), norm(b));
    a.canonicalize().unwrap_or(a) == b.canonicalize().unwrap_or(b)
}


/// Dev-debug logging: dlog! expands to eprintln! only under debug-logs feature.
macro_rules! dlog {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug-logs")]
        eprintln!($($arg)*);
    };
}
/// Re-exported so modules lifted out of this file can keep using `dlog!`.
pub(crate) use dlog;















/// Ask one line on stderr and return it trimmed. Esc and end of input are a
/// cancel (an error); Ctrl-C exits 130 like the signal would.
fn prompt_line(prompt: &str) -> Result<String> {
    answer_line(prompt, false)
}

/// [`prompt_line`] with nothing echoed, for secrets.
pub(crate) fn prompt_secret(prompt: &str) -> Result<String> {
    answer_line(prompt, true)
}

fn answer_line(prompt: &str, hidden: bool) -> Result<String> {
    let _open = ui::PromptOpen::new();
    match codeentry::read_line(prompt, codeentry::LineOpts { hidden, ..Default::default() })? {
        codeentry::LineAnswer::Line(line) => {
            // A hidden answer is a secret: the untrimmed copy is wiped too.
            let line = zeroize::Zeroizing::new(line);
            Ok(line.trim().to_string())
        }
        codeentry::LineAnswer::Cancelled => Err(policy::cancelled()),
        codeentry::LineAnswer::Interrupted => {
            codeentry::leave_alt_screen();
            exit_codes::interrupted_exit(exit_codes::INTERRUPTED)
        }
    }
}

fn command_arg(value: &str) -> String {
    if value.chars().all(|character| character.is_ascii_alphanumeric() || "-._/:".contains(character)) {
        return value.to_string();
    }
    #[cfg(windows)]
    {
        return format!("\"{}\"", value.replace('"', "\\\""));
    }
    #[cfg(not(windows))]
    {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}






// `cap_status_cmd` lived here: an 85-line reader for `ctl::try_cap_status`
// that no verb ever reached. NOT a disconnected feature: the ctl op it wraps
// is consumed live in the shell-capability path, so this was a second,
// unreached consumer. Deleted rather than wired.


// ----------------------------------------------------------- consent queue --
// Pending-request queue for live-approval consent (docs/design-identity-access-ux.md §2).
// Requests arrive via the daemon from peers requesting shell/mount/transfer.
// The daemon holds them until the owner explicitly approves or denies via CLI.
// Deny-by-default: a pending request carries NO access.




fn requests_path() -> PathBuf {
    crate::settings::config_dir().join("requests.json")
}

fn load_requests() -> Vec<PendingRequest> {
    std::fs::read_to_string(requests_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_requests(reqs: &[PendingRequest]) {
    if let Ok(json) = serde_json::to_string_pretty(reqs) {
        let _ = crate::platform::SecretFile::write_str(&requests_path(), &json);
    }
}


fn expire_requests(requests: &mut Vec<PendingRequest>) {
    let now = crate::capability::now_secs();
    let mut changed = false;
    let store = devices_store_snapshot();
    for r in requests.iter_mut().filter(|r| r.status == "pending") {
        if now.saturating_sub(r.timestamp) > REQUEST_TTL_SECS {
            r.status = "expired".to_string();
            changed = true;
        } else if request_covered(r, now) {
            // The access arrived by another route (`grant`, an Extend,
            // fleet policy): the ask is settled ("granted directly"),
            // not waiting. Approving it still works and only widens.
            r.status = filament_peerloop::consent::REQUEST_GRANTED.to_string();
            r.granted_at = Some(now);
            changed = true;
        } else if store
            .as_deref()
            .and_then(|arr| request_bar_in(arr, &r.peer, r.device_key().as_ref(), now))
            .is_some()
        {
            // The device was revoked, forgotten or ran out of access after it
            // asked. Approving it now could not let it in, so the request is
            // not waiting on anyone: withdraw it rather than list it.
            r.status = REQUEST_WITHDRAWN.to_string();
            changed = true;
        }
    }
    if changed {
        save_requests(requests);
    }
}

/// Does what the asker already holds here settle the ask? The device key the
/// request names (the key that asked), else its name. Reads the device store
/// (any route a grant arrived by is in it).
pub(crate) fn request_covered(r: &PendingRequest, now: u64) -> bool {
    let held = match r.device_key() {
        Some(key) => access_held_until_key(key, &r.capability, now),
        None => access_held_until(&r.peer, &r.capability, now),
    };
    filament_peerloop::consent::ask_covered(r, held, now)
}

/// What the device named `name` holds here for `capability` (the request
/// queue's word) right now, as the access engine answers it: `None` when
/// nothing allows it, `Some(None)` with no end, `Some(Some(t))` until `t`.
/// The name reaches a key through the one resolver; a device the owner made
/// holds no pairing certificate, so the key is not read from one.
pub(crate) fn access_held_until(name: &str, capability: &str, now: u64) -> Option<Option<u64>> {
    access_held_until_key(crate::device_names::key_called(name)?, capability, now)
}

/// [`access_held_until`] for the device with key `subject`.
pub(crate) fn access_held_until_key(subject: [u8; 32], capability: &str, now: u64) -> Option<Option<u64>> {
    let verb = filament_peerloop::access_gate::verb_of_request(capability)?;
    // A listing answers every device from one read of the access store.
    if let Some(held) = crate::listing_snapshot::held_until(subject, verb, now) {
        return held;
    }
    let me = crate::overlay::overlay_pubkey_bytes().ok()?;
    filament_peerloop::access_gate::held_until_in_dir(&crate::settings::config_dir(), me, subject, verb, now)
}

// The withdrawn status, the bar vocabulary and the refusal sentence moved to
// `filament-peerloop::consent`; the receive loop names them without a CLI type.
pub(crate) use filament_peerloop::consent::{REQUEST_WITHDRAWN, RequestBar};

/// The device store as parsed records, or None when it is absent or
/// unreadable (no opinion: nothing is withdrawn on a store we cannot read).
fn devices_store_snapshot() -> Option<Vec<Value>> {
    crate::devices_store::store().devices_snapshot().ok()
}

/// Pure but for the key-revocation file: why `peer` (a device name) is barred
/// from requests, judged against the device records `arr` at `now`.
pub(crate) fn request_bar_in(arr: &[Value], peer: &str, device: Option<&[u8; 32]>, now: u64) -> Option<RequestBar> {
    // The record of the device the request is from: by its key when the
    // request carries one (two records can go by one label), else by the
    // label it was filed under.
    let record = match device {
        Some(k) => crate::device_names::record_in(arr, &crate::device_names::DeviceAddr::for_key(k)),
        None => crate::device_names::record_in(arr, &crate::device_names::DeviceAddr::new(peer)),
    };
    // The device key to judge: the one the caller knows, else the one the
    // record holds.
    let key = device.copied().or_else(|| record.and_then(filament_peerloop::recv::store::record_key));
    let Some(record) = record else {
        // No record under that name. A member known only by its key (an owned
        // key, a group key, a device the owner made) has none, and is judged
        // by that key: cut or revoked bars it, nothing else does. Only a name
        // with no key to judge is forgotten.
        return match key {
            Some(key) if crate::devices_store::store().device_cert_revoked(&key, now) => Some(RequestBar::Revoked),
            Some(key) => crate::device_names::standing_here(&key).is_cut().then_some(RequestBar::Revoked),
            None => Some(RequestBar::Forgotten),
        };
    };
    // One reading of "revoked": the record's own marker or durable revoke, and
    // the device store's answer for the key (its key-revocation list, the
    // owner's cut): `DeviceStore::device_cert_revoked`.
    if record_is_revoked(record) || key.is_some_and(|k| crate::devices_store::store().device_cert_revoked(&k, now)) {
        return Some(RequestBar::Revoked);
    }
    match crate::identity_state::delegated_access_from_record(record) {
        Some(a) if a.expired(now) => Some(RequestBar::Expired(a.deadline)),
        _ => None,
    }
}

/// [`request_bar_in`] against this device's store. None when the store
/// cannot be read.
pub(crate) fn request_bar(peer: &str, device: Option<&[u8; 32]>) -> Option<RequestBar> {
    request_bar_in(&devices_store_snapshot()?, peer, device, crate::capability::now_secs())
}

/// Why `requests approve` refuses a barred device, with the one command that
/// actually restores its access. Moved to `filament-peerloop::consent`; the
/// receive loop prints the same sentence.
pub(crate) use filament_peerloop::consent::request_bar_refusal;

/// Withdraw every pending request from `peer` (it was revoked or forgotten).
pub(crate) fn withdraw_requests_for(peer: &str) {
    let mut requests = load_requests();
    let mut changed = false;
    for r in requests.iter_mut().filter(|r| r.status == "pending" && r.peer == peer) {
        r.status = REQUEST_WITHDRAWN.to_string();
        changed = true;
    }
    if changed {
        save_requests(&requests);
    }
}


/// The engine's verb for a requestable capability word.
fn request_verb(cap: &str) -> Option<tunlion_access::Verb> {
    match cap {
        "transfer" => Some(tunlion_access::Verb::Files),
        "mount" => Some(tunlion_access::Verb::Folders),
        "shell" => Some(tunlion_access::Verb::Shell),
        _ => None,
    }
}

/// Enqueue a consent request for a denied action from an identified peer.
/// No-op if the peer is unidentified, the cap is not requestable, or a
/// duplicate (same peer+cap) is already pending (dedup).
/// File a pending request from `device` (its authenticated key, which an
/// approval grants) shown as `dev_petname`.
fn enqueue_if_requestable(dev_petname: &str, device: [u8; 32], cap: &str) {
    let name = dev_petname.trim();
    if name.is_empty() || name == "<unverified>" {
        return;
    }
    match cap {
        "shell" | "mount" | "transfer" => {}
        _ => return,
    }
    // Lockdown files no request for what it refuses (requests spec 2.6: no
    // card, no request); files are not refused by it.
    if filament_peerloop::access_gate::lockdown_refuses(request_verb(cap)) {
        return;
    }
    // A revoked, forgotten or expired device's refusals are final: no grant
    // can let it in, so a request from it only invites an approval that does
    // nothing (and lets a barred device spam the owner's queue).
    if request_bar(name, Some(&device)).is_some() {
        return;
    }
    let mut requests = load_requests();
    expire_requests(&mut requests);
    let dup = requests
        .iter()
        .any(|r| r.device_key() == Some(device) && r.capability == cap && r.status == "pending");
    if !dup {
        add_pending_request(name, device, cap, &mut requests);
    }
}

fn request_ago(timestamp: u64) -> String {
    let ago = crate::capability::now_secs().saturating_sub(timestamp);
    if ago < 60 {
        format!("{ago}s ago")
    } else if ago < 3600 {
        format!("{}m ago", ago / 60)
    } else {
        format!("{}h ago", ago / 3600)
    }
}

fn request_entry(value: &Value) -> Option<fleet_ui::requests::RequestEntry> {
    let capability = value["capability"].as_str()?;
    Some(fleet_ui::requests::RequestEntry {
        id: value["id"].as_u64()?,
        peer: value["peer"].as_str()?.to_string(),
        capability: capability.to_string(),
        ago: request_ago(value["timestamp"].as_u64().unwrap_or(0)),
        // The request protocol does not carry provenance or a fingerprint.
        via: None,
        fingerprint: None,
        is_deliberate: fleet_ui::is_deliberate_capability(capability),
        wants: serde_json::from_value::<PendingRequest>(value.clone()).ok().and_then(|r| r.ask()),
        asked_at: value["timestamp"].as_u64().unwrap_or(0),
        // Part of the ask already held (a shorter grant): say until when.
        holds_until: value["peer"].as_str().and_then(|peer| {
            match access_held_until(peer, capability, crate::capability::now_secs()) {
                Some(Some(t)) => Some(t),
                _ => None,
            }
        }),
    })
}

fn request_entries(value: &Value, all: bool) -> Vec<fleet_ui::requests::RequestEntry> {
    value
        .get("requests")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|request| all || request["status"].as_str() == Some("pending"))
        .filter_map(request_entry)
        .collect()
}

fn local_request(id: u64) -> Option<PendingRequest> {
    load_requests().into_iter().find(|request| request.id == id)
}

/// What the owner's own device `name` last said of its lockdown, from the
/// daemon's `list-warm` reply: information only, never an access decision.
pub(crate) fn sibling_lockdown(value: Option<&Value>, name: &str) -> Option<bool> {
    value?
        .get("sibling_lockdown")?
        .as_object()?
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_bool())
}

/// The route word a `devices` row shows beside "online": only `lan` (a link
/// met by local discovery) is called out; direct and relay read as before.
/// The link is the device's by its key (`WarmView`), never by a name.
pub(crate) fn warm_device_route(value: Option<&Value>, key: Option<[u8; 32]>) -> Option<String> {
    (warm_route_kind(value, key)? == "lan").then(|| "lan".to_string())
}

/// The route of the held link to the device with `key`, for `devices --json`:
/// `lan`, `relay` or `direct`, from the daemon's own `route` label. None with
/// no held link, no key, or a label it does not know: it says less rather
/// than guess.
pub(crate) fn warm_route_kind(value: Option<&Value>, key: Option<[u8; 32]>) -> Option<&'static str> {
    filament_peerloop::warm_view::WarmView::parse(value?).route_kind(&key?)
}

/// The words for [`warm_route_kind`]'s route ("local network", "direct",
/// "relayed"), for `devices --json`: the desktop shows these and computes
/// none of its own.
pub(crate) fn warm_route_shown(value: Option<&Value>, key: Option<[u8; 32]>) -> Option<&'static str> {
    filament_peerloop::warm_view::WarmView::parse(value?).route_shown(&key?)
}

fn pending_request_count(value: Option<&Value>) -> usize {
    value
        .and_then(|v| v.get("requests"))
        .and_then(Value::as_array)
        .map(|requests| {
            requests
                .iter()
                .filter(|request| request["status"].as_str() == Some("pending"))
                .count()
        })
        .unwrap_or(0)
}


/// The absolute time an invitation or grant ends. Moved to
/// `filament-peerloop::consent` and re-exported: the CLI prints the same text.
pub(crate) use filament_peerloop::consent::format_approval_expiry;




/// Compact human duration ("30d", "8h", "15m", "90s") for copy that names a
/// signed budget. Never em-dashes.
fn fmt_short_duration(secs: u64) -> String {
    if secs >= 86400 && secs % 86400 == 0 {
        format!("{}d", secs / 86400)
    } else if secs >= 3600 && secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}






#[test]
fn every_canonical_capability_is_mintable_in_an_invitation() {
    // The ceiling vocabulary and the cap-store vocabulary are the same
    // vocabulary. If a capability can be granted but cannot be written into the
    // invitation that bounds it, no joined device can ever legitimately hold it.
    for cap in crate::capability::CANONICAL_CAPABILITIES {
        assert_eq!(
            mint_capability(cap).ok().as_deref(),
            Some(*cap),
            "`add --allow {cap}` is rejected, so no invitation can ever confer it"
        );
    }
}


// interactive_mint_options lived here. It drove the guided capability/lifetime
// picker for `ephemeral mint`, and went dead when that verb collapsed into
// `add --for runner`. Left behind by that change and found by the warning
// count, not by reading: rustc had been saying "never used" ever since.


/// Render a duration the way the pickers show it.
fn human_duration(secs: u64) -> String {
    match secs {
        s if s % 604_800 == 0 && s >= 604_800 => format!("{}d", s / 86_400),
        s if s % 86_400 == 0 && s >= 86_400 => format!("{}d", s / 86_400),
        s if s % 3600 == 0 && s >= 3600 => format!("{}h", s / 3600),
        s if s % 60 == 0 && s >= 60 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}


/// The joined device's owner record: the stored device whose cert chains to our
/// own joined cert's issuer but is not this machine. `depart` uses it to reach
/// the owner and ask it to free the slot now.
fn joined_owner_record() -> Option<(String, String)> {
    let mine = local_device_cert()?;
    crate::devices_store::store().pairings().into_iter().find_map(|p| {
        let cert = crate::devices_store::store()
            .devices_find_by_device_pub(&p.key())
            .and_then(|r| filament_peerloop::recv::store::record_cert(&r))?;
        (cert.user_pub == mine.user_pub && cert.device_pub != mine.device_pub).then_some((p.label, p.secret))
    })
}







/// Enroll as delegated + send files in one session.
/// Read a delegation credential from an owner-only file.
///
/// ONE LOADER. This was written twice, byte for byte, in enroll_and_send_cmd and
/// enroll_and_netcat_cmd (the second even said "same as enroll_and_send_cmd" and
/// then repeated it), and it read a bundle format that only `ephemeral mint`
/// produced. Both callers need exactly two things out of it: the capability list
/// to show, and the issuer fingerprint to derive the enrolment channel from.
///
/// Both are in the ordinary invitation, so there is no second format to keep.
/// `enroll_channel(full_key)` IS `enroll_channel_fp(fingerprint(full_key))`, so
/// the 8-byte fingerprint an invitation carries reaches the same rendezvous the
/// daemon derives from its full key.
fn load_delegation(path: &std::path::Path) -> Result<crate::ephemeral::Invitation> {
    let raw = Zeroizing::new(read_owner_only_file(path)?);
    let inv = parse_invitation(raw.as_str())?;
    if inv.expires <= identity::now_secs() {
        bail!("this key has expired");
    }
    Ok(inv)
}


// enroll_and_netcat_cmd lived here: 178 lines that enrolled with a delegated
// credential and then opened an l2 shell. It had NO caller, and the verb it
// served was removed earlier (see the note about the dead netcat verb and its
// ProxyCommand call sites). It shared 138 of 169 normalised lines with
// enroll_and_send_cmd and had already drifted from it.
//
// Deleted rather than deduplicated. The first move here was to lift the shared
// prologue and loop into one driver with a tail enum, which built and passed,
// and was the wrong answer: it was abstracting a branch nothing could reach.
// With one live caller there is nothing to share, and a plain function is
// simpler than an enum that exists to serve a dead arm.


/// Respond to an identity-auth-key-enroll-request with a nonce challenge.
/// Step 1: rate-limit BEFORE expensive ops (anti-flood).
/// Step 2: verify join key against owner.
/// Step 3: generate CSPRNG nonce, store, send challenge.
/// The requesting device's standing, lifted from its stored record.
///
/// Keyed by DEVICE KEY, not by name: names are re-usable and renewal must
/// follow the identity, not the label.



/// The refusal for a `kill` that did not succeed, or None when it did.
fn kill_failure(pid: u32, status: &std::process::ExitStatus) -> Option<String> {
    if status.success() {
        return None;
    }
    Some(format!(
        "could not stop the daemon (pid {pid}): `kill` failed ({status}), so it is still running. \
         It is probably owned by another user, for example started with sudo; stop it as that user \
         (`sudo tunlion down`). The pidfile is kept so `tunlion status` and `tunlion reset` still see it."
    ))
}

pub(crate) fn stop_daemon() -> Result<Option<u32>> {
    // The pidfile names the daemon; a daemon whose pidfile is gone (an older
    // `down` deleted it while the process lived on) is still found through the
    // pid it recorded in the election lock it holds.
    match daemon_alive().or_else(daemon_stop::orphaned_lock_holder) {
        Some(pid) => {
            // Taken BEFORE signalling, so the wait below can tell this daemon
            // from an unrelated process that later reuses its pid.
            let exe = platform::process_exe_path(pid);
            // Capture the process incarnation BEFORE signalling: a pid that is
            // reused by another tunlion must never be force-terminated.
            let start = platform::process_start_token(pid);
            daemon_stop::mark_down(pid);
            // #191: a managed service restarts a killed process. systemd's
            // Restart=always reacts to an UNEXPECTED exit; a manual
            // `systemctl stop` is authoritative and is not restarted. So stop
            // through the manager first, and only fall back to a bare kill
            // when no manager owns the daemon (a foreground `up`, or a
            // non-service-managed box).
            let mut note_override: Option<&str> = None;
            let mut launchd_note: Option<String> = None;
            match platform::ask_daemon_to_stop(pid) {
                Ok(platform::StopAsk::UseSignals) => {
                    // A launchd job is restarted by `KeepAlive` when its process
                    // ends, so it is unloaded, not killed.
                    match runtime_support::stop_launchd_service(pid) {
                        Ok(Some(target)) => launchd_note = Some(runtime_support::launchd_unloaded_note(&target)),
                        Err(why) => bail!("could not stop the daemon: {why}. The pidfile is kept."),
                        Ok(None) => {}
                    }
                    if launchd_note.is_none() && !stop_managed_service(pid) {
                        let status = crate::platform::command("kill").arg(pid.to_string()).status()?;
                        // A failed kill leaves the daemon running. Saying
                        // "stopped" and deleting the pidfile would hide it from
                        // `status` and `reset` while it keeps serving.
                        if let Some(why) = kill_failure(pid, &status) {
                            bail!("{why}");
                        }
                    }
                }
                // Windows: no `kill` program and no SIGTERM (spawning `kill`
                // failed with "program not found" and the daemon kept running,
                // incident: a Windows device). The daemon's stop event was set instead.
                Ok(platform::StopAsk::Sent) => {}
                Ok(platform::StopAsk::Denied) => bail!(
                    "could not stop the daemon (pid {pid}): it runs elevated (as Administrator) and this \
                     terminal does not, so Windows refuses the request. It is still running. Run \
                     `tunlion down` from an elevated terminal. The pidfile is kept."
                ),
                Ok(platform::StopAsk::NoListener) => {
                    // An older daemon has no stop event: end it now, but only
                    // if the pid is still the exact incarnation captured above.
                    // A recycled pid (or one whose start token cannot be read)
                    // is never force-terminated.
                    if !daemon_stop::safe_to_force(pid, exe.as_deref(), start.as_deref()) {
                        bail!(
                            "could not stop the daemon (pid {pid}): it has no stop request listener (an older \
                             tunlion), and the process at that pid cannot be verified as the daemon, so it was \
                             not terminated. The pidfile is kept."
                        );
                    }
                    if let Err(e) = platform::escalate(pid, platform::Escalate::Kill) {
                        bail!(
                            "could not stop the daemon (pid {pid}): it has no stop request listener (an older \
                             tunlion) and terminating it failed ({e}); it is still running. If it runs elevated, \
                             run `tunlion down` from an elevated terminal. The pidfile is kept."
                        );
                    }
                    note_override = Some("; it had no stop request listener (an older tunlion), so it was terminated");
                }
                Err(e) => bail!("could not ask the daemon (pid {pid}) to stop: {e}. It is still running; the pidfile is kept."),
            }
            // Stopped means GONE. A suspended daemon cannot act on SIGTERM and a
            // busy one may take a moment; "stopped" used to be printed 6 ms
            // after the signal while the process lived on, holding the lock the
            // next `up` then lost to. Wait (bounded), resume, then kill.
            let (how, replaced) = daemon_stop::await_exit(pid, exe.as_deref(), start.as_deref())?;
            // Only delete a pidfile that still names the daemon we stopped,
            // under the same instance lock `up` holds before write_pidfile, so
            // a replacement cannot write between the check and the remove.
            let removal = if replaced {
                daemon_stop::PidfileRemoval::NotOurs
            } else {
                daemon_stop::remove_pidfile_if_stopped(
                    &pidfile(),
                    &platform::Paths::config_path("up.lock"),
                    pid,
                    start.as_deref(),
                )
            };
            let extra = if replaced {
                "; another process now holds that pid, so its pidfile was left untouched".to_string()
            } else {
                match removal {
                    daemon_stop::PidfileRemoval::LockBusy => {
                        "; another daemon process holds the election lock (running or starting), so the pidfile was left untouched".to_string()
                    }
                    daemon_stop::PidfileRemoval::LockError(e) => format!(
                        "; the election lock could not be checked ({e}), so the pidfile was left untouched"
                    ),
                    daemon_stop::PidfileRemoval::NotOurs => {
                        "; the pidfile names another daemon/incarnation, so it was left untouched".to_string()
                    }
                    daemon_stop::PidfileRemoval::RemoveFailed(e) => format!(
                        "; the pidfile was ours but could not be removed ({e})"
                    ),
                    daemon_stop::PidfileRemoval::Removed
                    | daemon_stop::PidfileRemoval::Missing => String::new(),
                }
            };
            ui::say(&format!(
                "  {} stopped (pid {pid}){}{extra}{}",
                ui::paint(ui::Tone::Ok, ui::glyph_ok()),
                note_override.unwrap_or_else(|| how.note()),
                launchd_note.unwrap_or_default()
            ));
            Ok(Some(pid))
        }
        None => {
            ui::say("  not running");
            Ok(None)
        }
    }
}

fn down_cmd() -> Result<()> {
    stop_daemon().map(|_| ())
}







// ---------------------------------------------------------------- reset -----
// `tunlion reset`: a conservative clean-slate for the LOCAL machine. It removes
// only tunlion's OWN state under the config dir (identity/overlay keys, the
// paired-device store, the capability store, pending consent requests, its
// ssh host-key pins). It never touches ~/.ssh or anything under /etc/ssh.

/// Remove `path` if present: Ok(true) removed, Ok(false) absent (idempotent),
/// Err when it exists and could not be removed. The error is the caller's to
/// report: swallowing it is how `reset` used to print "clean slate" over state
/// it had failed to delete. A symlink is removed, never followed.
fn reset_remove(path: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path).map(|()| true),
        Ok(_) => std::fs::remove_file(path).map(|()| true),
    }
}


// ------------------------------------------------------------ introduce ----
// Vouched pairing: the hub (which already trusts A and B) mints a fresh
// secret and delivers it to both over channels it has PROVEN itself on
// (fingerprint-bound, C20). Receivers only honor pair-intro from a verified
// link, so a stranger, or the server, can't inject trust.


// ----------------------------------------------------------------- pair ----
// L1-a (PAKE v2): remembering a device is a first-class ceremony, no file
// transfer to pretend through. The first-pairing now runs a real SPAKE2 PAKE
// over the SPOKEN code so a malicious signaling server cannot MITM enrollment.
//
// The load-bearing change vs v1:
//   - The CLIENT mints the words locally (server sees only the numeric
//     nameplate); the password (words) NEVER reaches the server.
//   - SPAKE2 runs over the opaque `signal` relay BEFORE any secret exists.
//   - A key-confirmation MAC folds in the SORTED DTLS fingerprints + caps, so a
//     server that substitutes a DTLS cert OR rewrites caps is DETECTED → abort.
//   - The 32-byte pinned secret is HKDF(K), AGREED, never transmitted. The old
//     `pair-keep` secret-over-DataChannel step is GONE from the v2 path.
//   - Downgrade is structurally impossible: a v2 client NEVER sends pair-keep
//     and NEVER stores a secret from a received pair-keep. A received pair-keep
//     means the peer is v1 → abort with "update to pair securely". A server
//     stripping `v:2` therefore cannot force the readable-secret path.
//
// The opaque PAKE payloads carried on `signal` (the 33-byte SPAKE2 element and
// the 32-byte confirmation MAC) are encoded/decoded by the shared
// `pake_ceremony` module, which also owns the ceremony state machine that BOTH
// `pair` and the transfer path (`send --code` / `recv`) now run.
use pake_ceremony::{pair_v2_caps, Ceremony, Inbound as PakeInbound};


/// Map a codeentry Outcome::Cancelled into a clean error (used by the wired
/// commands so a cancel exits non-zero without a stack-y message).
/// Where a written credential lands when the operator did not name a file.
///
/// Named after the invitee when we know it so two of them in one directory do
/// not collide. Both callers use this, because "the default path" is exactly
/// the sort of thing that gets spelled twice and then differs.
fn invite_path_for(named: Option<&str>, kind: &str) -> std::path::PathBuf {
    let stem = named.unwrap_or(kind);
    let safe: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    // The FILE NAME is prose, unlike the `filament-invite:` token prefix inside
    // it, which is wire format and must not change. A first-time user reading
    // `filament-invite-device.txt` from a tool called tunlion wondered whether
    // they had the right tool.
    std::path::PathBuf::from(format!("tunlion-invite-{safe}.txt"))
}




/// Does this positional look like a pairing code rather than a device name?
///
/// `add <name>` and the removed `add <code>` spelling occupy the same argv slot,
/// so this decides which the operator meant. A code is WORD-WORD-NNNN or
/// WORD-WORD-WORD-NNNN: at least two dashes and a last segment of exactly four
/// digits, the machine-assigned connect number.
///
/// The old rule was "contains a dash and any digit", which was fine while the
/// name only arrived through --for and became wrong the moment it went
/// positional: `add my-laptop-2` was answered with "run tunlion join
/// my-laptop-2".
use filament_pair::is_pairing_code as token_is_pairing_code;





// ---------------------------------------------------------- link machinery --
// One peer at a time, but with the browser's survival rules: establishment
// watchdog (C3), disconnected-grace + ICE restart + reconnect attempts (C4),
// fresh ICE config per attempt (C5), uid supersede on rejoin (C6), and a
// rejoin window when the peer's socket dies entirely.




/// Per-peer-link map keyed by warm-pty `session` -> (pid, sid), so a later
/// `pty-resize` op can relay to the right stream. Shared between the event loop
/// (lookup) and the spawned bridge tasks (insert/remove). Inert on non-unix.

/// Classification result for the bare-argument comfort router. Pure data, no side
/// effects: the caller owns the argv rewrite and the user-visible error.
#[derive(Debug, PartialEq, Eq)]
enum BareTarget {
    /// `help` is not a real subcommand on the un-built clap command, so rewrite
    /// to `--help`.
    Help,
    /// An existing local path: `send <path> --code`.
    Send,
    /// A 4-digit nameplate looks like a pairing code (preserved muscle memory).
    Add,
    /// A 2-3 digit nameplate looks like a legacy transfer code.
    Receive,
    /// `device:port` -> forward local-port device remote-port.
    Forward { lport: String, peer: String, rport: String },
    /// `<device>.<mesh name>` or `<device>.<mesh name>:port` -> reach.
    Reach(String),
    /// A bare known device name -> shell.
    Shell,
    /// The token is both a file and a device name; refuse to pick a side.
    AmbiguousFileDevice,
    /// Nothing recognized; the caller should print the did-you-mean path.
    Unknown,
}


/// Install shared diagnostics and descriptive probes, never correctness state.
fn install_transport_hooks() {
    use filament_transport::hooks;
    hooks::set_trace(|m| ui::trace(m));
    hooks::set_debug(|m| ui::debug(m));
    hooks::set_say(|m| ui::say(m));
    hooks::set_critical(|m| ui::critical(m));
    hooks::set_mark(|m| ui::mark_line(m));
    hooks::set_ip_class(|ip| doctor::ip_class(ip));
    hooks::set_iface_for_ip(|ip| doctor::iface_for_ip(ip));
    hooks::set_resolve_iface_name(|addr| {
        if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
            for iface in interact::enumerate_interfaces() {
                if iface.ips.iter().any(|i| *i == ip) {
                    return iface.name;
                }
            }
        }
        "?".to_string()
    });
}


/// The subcommand named on the command line (aliases resolved), for the
/// closed-pipe rule: the first argument that names one, as the --json
/// envelope's verb is found. None for bare `tunlion`, `--help`, `--version`.
fn verb_on_command_line() -> Option<String> {
    use clap::CommandFactory;
    let c = Cli::command();
    std::env::args().skip(1).find_map(|t| {
        c.get_subcommands()
            .find(|sc| sc.get_name() == t || sc.get_all_aliases().any(|a| a == t))
            .map(|sc| sc.get_name().to_string())
    })
}

/// Windows debug/release builds can exhaust the default 1 MB main-thread stack
/// while constructing the large Clap command tree, before `main` can dispatch
/// even a harmless command. The observed failure was an interactive shell
/// printing `thread 'main' has overflowed its stack` before the menu. Run the
/// real entry point on a bounded larger stack. This is a startup-stack fix, not
/// a privilege or sandbox boundary.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match std::thread::Builder::new()
        .name("tunlion-main".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(main_inner)
    {
        Ok(handle) => handle
            .join()
            .unwrap_or_else(|_| std::process::ExitCode::from(1)),
        Err(_) => main_inner(),
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    main_inner()
}

fn main_inner() -> std::process::ExitCode {
    filament_peerloop::test_latmark("exec cli-start");
    // First, while this is the only thread: take a join key out of the
    // environment so nothing started from here inherits it.
    crate::authkey::take_from_env_before_threads();
    // A daemon started from inside a served session must not pass that
    // session's marker on to what it starts for itself: lockdown ends every
    // process that carries it (served_procs). Before any thread exists.
    if std::env::args().nth(1).as_deref() == Some("up") {
        // SAFETY: no other thread exists yet, so nothing reads the
        // environment concurrently.
        unsafe { std::env::remove_var(filament_peerloop::shell::user_env::REMOTE_SESSION_ENV) };
    }
    // Build the runtime AFTER deciding how much of one is needed. This is the
    // only reason `main` is not `#[tokio::main]`: that macro picks the runtime
    // before anything can look at the command.
    // The macOS network helper runs as root: route it before any start-up
    // reads config, settings or the environment (platform/utun_helper.rs).
    if let Some(code) = platform::network_helper_entry() {
        return code;
    }
    ui::mark_start();
    // Before anything draws: a classic Windows console interprets escapes only
    // once asked (see platform::enable_vt_output).
    platform::enable_vt_output();
    // A Start Menu launch keeps its window and comes back to the menu after an
    // action instead of closing on the result (first_screen::maybe_run_home_loop).
    if let Some(code) = first_screen::maybe_run_home_loop() {
        return code;
    }
    ui::exit_quietly_on_broken_pipe();
    ui::set_closed_pipe_verb(verb_on_command_line().as_deref());
    // A store saved before pairings were keyed by device key is not read; say so
    // once, on stderr, before the command shows an empty list.
    if let Some(why) = crate::devices_store::store().format_refusal() {
        ui::critical(&why);
    }
    let first = std::env::args().nth(1);
    // A bare launch at a terminal is the menu, and the menu leads straight into
    // network actions (and pre-connects signaling while it waits for a key), so
    // it needs worker threads. Bare and non-interactive stays the light tour.
    let menu = first.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin());
    let light = is_light_command(first.as_deref()) && !menu;
    // Every command that opens connections (the daemon `up` under launchd or
    // systemd, foreground serving, exec and shell) raises its soft open-file
    // limit first, while this is the only thread: macOS hands every process
    // 256, which a daemon holding a dozen peer connections exhausts. Children
    // get the original back (platform::command, pty::spawn_shell).
    if !light {
        filament_peerloop::fd_limit::raise();
    }
    let rt = if light {
        tokio::runtime::Builder::new_current_thread().enable_all().build()
    } else {
        tokio::runtime::Builder::new_multi_thread().enable_all().build()
    };
    let result = match rt {
        Ok(rt) => {
            let r = rt.block_on(async_main());
            filament_peerloop::test_latmark("exec cli-done");
            // Never let the runtime's drop hold the exit. Dropping a runtime
            // waits for EVERY blocking-pool task, including an uncancellable
            // stdin read that nobody will ever satisfy, and by then the
            // signal tasks are gone, so Ctrl-C and SIGTERM are caught and
            // ignored. A finished command was observed parked here until
            // Enter was pressed. Bounded: real blocking work (a final fsync)
            // still gets its moment.
            rt.shutdown_timeout(std::time::Duration::from_millis(500));
            r
        }
        Err(e) => Err(e.into()),
    };
    // Queued stderr (the daemon's log writer) reaches its destination before
    // the process ends; bounded, so a stalled destination cannot hold the exit.
    // Every failure leaves through here: one report, in the form the caller
    // asked for, with a code from the documented taxonomy (exit_codes.rs).
    let code = match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            let code = exit_codes::report(&e);
            std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    };
    // Queued stderr (the daemon's log writer), the report included, reaches
    // its destination before the process ends; bounded, so a stalled
    // destination cannot hold the exit. Flushed after the report: a report
    // queued behind the flush was lost (`up` with no identity exited 9 with
    // no message, about one run in three).
    ui::flush_stderr(std::time::Duration::from_millis(500));
    code
}



fn default_mount_point(peer: &str, remote: &str) -> String {
    let leaf = Path::new(remote)
        .file_name()
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "files".to_string());
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join("Tunlion Mounts").join(peer).join(leaf).display().to_string()
}


// ------------------------------------------------------------------ mount --
// Mount a peer directory locally over the mesh-native mount protocol, presented
// through FUSE. Linux only for now (macOS/Windows adapters are a later round).




// ----------------------------------------------------------------- update --
// Self-update against GitHub releases (tags cli-vX.Y.Z). Downloads the
// archive for this platform, verifies it against SHA256SUMS, and atomically
// replaces the current executable.


fn release_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-musl"),
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("windows", "x86_64") => Some("x86_64-pc-windows-msvc"),
        _ => None,
    }
}


// ------------------------------------------------------------------- send --




fn send_outcome(completed: usize, declined: usize) -> SendOutcome {
    if declined == 0 {
        SendOutcome::Complete { completed }
    } else {
        SendOutcome::Declined { completed, declined }
    }
}


// ------------------------------------------------------------------- recv —

/// Reduce a remote-supplied file name to a safe single path component: basename
/// only (no path separators or `..`), with control characters (including NUL)
/// stripped. A NUL in particular would fail the CString conversion in
/// safe_open_beneath and abort the whole receive loop, so a peer must not be able
/// to embed one. Empties / `.` / `..` fall back to a fixed name.














/// Park in-flight receives: sync so the .part files are complete up
/// to the last byte received, then drop the per-link routing. Resume picks
/// them up from disk.
async fn flush_inflight(by_sid: &mut HashMap<(String, u32), IncomingFile>) {
    for (_sid, inc) in by_sid.drain() {
        let f = inc.file.clone();
        let _ = tokio::task::spawn_blocking(move || { let _ = f.sync_all(); }).await;
        ui::debug(&format!("{}: parked at {} for resume", inc.name, human(inc.received.load(Ordering::Relaxed))));
    }
}


impl TtyGuard {
    fn raw() -> TtyGuard {
        let saved = crate::platform::command("stty")
            .arg("-g")
            .stdin(std::process::Stdio::inherit())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        if saved.is_some() {
            let _ = crate::platform::command("stty")
                .args(["-icanon", "-echo", "min", "1", "time", "0"])
                .stdin(std::process::Stdio::inherit())
                .status();
        }
        TtyGuard { saved }
    }
    fn restore(&self) {
        if let Some(s) = &self.saved {
            let _ = crate::platform::command("stty")
                .arg(s)
                .stdin(std::process::Stdio::inherit())
                .status();
        }
    }
}

impl Drop for TtyGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// C22: per-process token marking a locally re-enqueued (consented) offer.
/// A remote peer cannot know it, so it cannot forge consent in a control msg.
fn consent_token() -> &'static str {
    static T: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    T.get_or_init(fresh_secret)
}

fn offer_question(sender: &str, name: &str, size: u64, paired: bool) -> String {
    let sender = if sender.is_empty() { "unknown peer" } else { sender };
    // The offered name is the peer's raw string: show it the way it would be
    // saved (no separators, controls, or bidi overrides), never verbatim.
    let name = safe_incoming_name(name);
    let hint = if paired { " [paired]" } else { "" };
    format!(
        "  {}{} offers {} ({}), accept? [y/N] ",
        ui::paint(ui::Tone::Bold, sender),
        hint,
        name,
        human(size)
    )
}

// -------------------------------------------------------------------- tests --

#[cfg(test)]
mod tests;
/// Security decisions the mutation probe found unpinned.
#[cfg(test)]
mod security_pins_tests;
