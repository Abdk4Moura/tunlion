//! L2: the wire vocabulary and the stream multiplexer, carved out of
//! `cli/src/l2.rs`.
//!
//! This module owns the part of L2 that is a protocol and a router, not a
//! command: stream ids, the per-link stream table, the open/ack/close state
//! machine, and the pumps between a data-channel stream and a local socket.
//! It has no terminal, no settings, and no link establishment; the acceptor's
//! two host edges go through [`crate::host::HostServices`].
//!
//! Later slices add siblings here (forward admission, PTY sessions, link
//! bring-up, proxy, mesh, ssh, mount) rather than growing `cli/src/l2.rs` again.
//! Every item `cli/src/l2.rs` re-exports keeps its old path, so existing
//! callers do not change.

pub mod forward;
pub mod mux;
pub mod policy;
pub mod warm;
pub mod warm_exec;
pub mod warm_send;

use std::collections::HashMap;
use std::sync::Arc;

/// What an exec says when the link is up but the peer never acknowledged the
/// open. The link existed, so the peer had been reachable; the likely causes
/// are a path that stopped carrying traffic (a partition, a network change, a
/// firewall) or a daemon there that has stopped serving. The old text ended
/// with "or running a build without exec", which the chaos fuzzer found
/// pointing users at the peer's version during a plain network partition
/// (every build has exec). Lives here, not in the unix-only `warm_exec`, because the CLI's one-shot
/// path (every platform) says the same thing. Pure.
pub fn no_answer_message(peer: &str) -> String {
    format!(
        "no answer from '{peer}' over the link: the connection may have stopped carrying traffic \
         (a network change or a firewall between you), or tunlion on '{peer}' is not responding. \
         `tunlion reach {peer}` checks the link"
    )
}


/// The `ProxyCommand` option an ssh client runs to reach `peer`'s port
/// through tunlion. One builder for every call site (ssh, mount, rsync).
pub fn ssh_proxy_command(
    exe: &std::path::Path,
    server: &str,
    relay: bool,
    peer: &str,
    rport: u16,
) -> String {
    let exe = exe.to_string_lossy();
    let mut command = format!("{exe} --server {server}");
    if relay {
        command.push_str(" --relay");
    }
    command.push_str(&format!(" nc {peer} {rport}"));
    format!("ProxyCommand={command}")
}

/// The per-peer mux table the receive driver owns. Every L2 sector (mount,
/// forward, pty, exec, sync) receives THIS map: one SID namespace and one
/// close/ack path per link, never a private mux.
#[cfg(test)]
pub(crate) mod peer_sid_tests;

pub type MuxMap = HashMap<String, Arc<mux::Mux>>;

/// How long to wait for a peer's answer on a link whose measured round trip
/// is `rtt_ms`: `floor`, what a fast link keeps for the peer's own work, plus
/// three round trips, the probe timeout QUIC starts a path with (RFC 9002:
/// smoothed RTT plus four times its variation, the variation half the first
/// sample). A slow path is slow, not failed: every request/answer wait on a
/// link is this one function (exec open, exec tail; cold and warm).
pub fn answer_wait(floor: std::time::Duration, rtt_ms: Option<u64>) -> std::time::Duration {
    floor + std::time::Duration::from_millis(rtt_ms.unwrap_or(0).saturating_mul(3))
}

#[cfg(test)]
#[test]
fn an_answer_wait_grows_with_the_links_round_trip() {
    use std::time::Duration;
    assert_eq!(answer_wait(Duration::from_secs(10), None), Duration::from_secs(10));
    assert_eq!(answer_wait(Duration::from_secs(10), Some(8_600)), Duration::from_millis(35_800));
}

/// The mux a verb opens a stream on over `t`, the link `warm_link_for` chose
/// for `pid`. The map's mux is that link's only while it rides THAT transport:
/// a link replaced under the same peer id (a new generation, a direct path
/// that took over) leaves the old mux holding the old transport, and every
/// open sent on it went into a link the peer had already closed. The daemon
/// saw no answer, read the live link as a zombie, and a member's shell could
/// never come back over its daemon's new link. Here a mux on another
/// transport is replaced by one on `t`; the old one is shut down when its
/// transport is dead (its streams went with it). The new mux numbers its
/// streams on from the old one: the peer retires every sid it saw.
pub async fn mux_for_link(
    muxes: &mut MuxMap,
    pid: &str,
    t: &Arc<dyn filament_transport::net::Transport>,
    host: Arc<dyn crate::host::HostServices>,
    log: &Arc<dyn crate::host::LogSink>,
) -> Arc<mux::Mux> {
    if let Some(m) = muxes.get(pid) {
        if same_transport(&m.transport(), t) {
            return m.clone();
        }
    }
    let fresh = mux::Mux::new(t.clone(), host);
    if let Some(old) = muxes.get(pid) {
        // The peer fences every sid it already saw on this peer id.
        fresh.continue_sids_from(old);
        // A replaced path that is still open drains: its live sessions stay
        // on it, reached through the new mux; only new opens move.
        if old.transport().is_alive() && !old.transport().is_dead() {
            fresh.inherit(old).await;
        }
    }
    if let Some(old) = muxes.insert(pid.to_string(), fresh.clone()) {
        log.say(&format!("l2: the mux for {pid} rode a replaced link; opens now ride the live one"));
        if !old.transport().is_alive() || old.transport().is_dead() {
            tokio::spawn(async move { old.shutdown_all().await });
        }
    }
    fresh
}

/// Whether two handles name the same transport object. Pure.
pub fn same_transport(
    a: &Arc<dyn filament_transport::net::Transport>,
    b: &Arc<dyn filament_transport::net::Transport>,
) -> bool {
    std::ptr::eq(Arc::as_ptr(a) as *const (), Arc::as_ptr(b) as *const ())
}

pub use mux::{
    ExecCtl, L2_SID_BASE, MAX_STREAMS_PER_LINK, Mux, OpenOutcome, OpenVerdict, PipeItem, streams_ride,
    StreamRecheck, TreeSignal, is_l2_sid, is_peer_sid, note_inbound_sid, our_half_sid_opens,
    serve_stream, wire_sid,
};
pub use warm::{open_member_stream, open_stream, open_stream_verified_reason, MemberOpen, WarmOpen};
pub use warm::{
    open_pty_stream_verified, serve_opened_stream, serve_verified_stream,
    serve_verified_stream_until_close, warm_verify_window, WarmPtyVerdict,
};

/// Process-wide live-PTY cap shared by acceptors and hosts.
pub const MAX_PTYS_GLOBAL: usize = 32;

/// A detached PTY session (its link dropped, nobody reattached) is reaped after
/// this. Long enough to ride out a mobile network handoff, a tab suspend or a
/// laptop lid closed for a coffee, short enough that a closed laptop does not
/// leave a shell alive for hours. One definition: the host's reaper, the
/// client's reconnect window and the capacity refusal all name this figure.
pub const PTY_DETACHED_IDLE: std::time::Duration = std::time::Duration::from_secs(600);

/// How many DETACHED sessions one peer (one device scope) may hold. A fresh
/// shell for that peer evicts its oldest detached session beyond this, so
/// terminals that went away without a goodbye (a killed client, a closed tab, a
/// dropped link nobody came back for) can never pile up until the peer is
/// refused (#927). Attached sessions are never evicted, and one peer's open
/// never evicts another peer's session.
pub const MAX_DETACHED_PER_PEER: usize = 4;

/// The device scope of a stable PTY session key: everything before its LAST
/// separator. Admission keys are `<verified device | link id>\u{1}<client id>`
/// (the client id may not contain the separator, and a client that sent none
/// gets `<scope>\u{1}#<sid>`), so the scope is the device. An agreement key is
/// `agreement\u{1}<id>\u{1}<sid>`, so its scope is that one agreement, never
/// every agreement at once. A key without a separator is its own scope. Pure.
pub fn pty_session_scope(session_id: &str) -> &str {
    session_id
        .rsplit_once('\u{1}')
        .map(|(scope, _)| scope)
        .unwrap_or(session_id)
}

/// The refusal when the process-wide PTY cap is full and this peer has no
/// detached session of its own to give up. Starts with the old wire text, which
/// clients already classify, and says what to do.
pub fn pty_capacity_reason() -> String {
    format!(
        "too many streams: this device already runs {MAX_PTYS_GLOBAL} shells; \
         exit a shell you no longer use, or wait up to {} min for disconnected ones to end",
        PTY_DETACHED_IDLE.as_secs() / 60
    )
}

/// The refusal when this link already carries [`MAX_STREAMS_PER_LINK`] live
/// streams. Detached shells hold none, so the remedy is a live stream.
pub fn pty_link_full_reason() -> String {
    format!(
        "too many streams: this connection already carries {MAX_STREAMS_PER_LINK} \
         (shells, forwards, mounts); end one you no longer use and try again"
    )
}
/// Close reason for a resume with no live session.
pub const NO_SUCH_SESSION: &str = "no such session";

#[cfg(test)]
mod no_answer_tests {
    #[test]
    fn no_answer_points_at_the_link_not_the_peers_version() {
        let m = super::no_answer_message("alpha");
        assert!(m.contains("stopped carrying traffic") && m.contains("`tunlion reach alpha`"), "{m}");
        assert!(!m.contains("build without exec"), "{m}");
    }

    #[test]
    fn a_session_scope_is_the_admitted_device_prefix() {
        assert_eq!(super::pty_session_scope("phone\u{1}client-1"), "phone");
        assert_eq!(super::pty_session_scope("pid-7\u{1}a"), "pid-7");
        // A client that sent no id is still scoped to its device (#927 review:
        // per-sid scopes let it bypass the per-peer bound).
        assert_eq!(super::pty_session_scope("phone\u{1}#0x80000009"), "phone");
        // One agreement's sessions never share a scope with another's.
        assert_eq!(super::pty_session_scope("agreement\u{1}a1\u{1}0x80000009"), "agreement\u{1}a1");
        assert_ne!(
            super::pty_session_scope("agreement\u{1}a1\u{1}0x80000009"),
            super::pty_session_scope("agreement\u{1}b2\u{1}0x80000009")
        );
        // A key without a separator is its own scope.
        assert_eq!(super::pty_session_scope("legacy"), "legacy");
    }

    #[test]
    fn capacity_refusals_keep_the_classified_prefix_and_say_what_to_do() {
        for r in [super::pty_capacity_reason(), super::pty_link_full_reason()] {
            assert!(r.starts_with("too many streams"), "{r}");
            assert!(r.contains("no longer use"), "{r}");
        }
        assert!(super::pty_capacity_reason().contains("10 min"));
    }
}
