//! Inbound `l2-open` (forward) admission.
//!
//! This is the half of `cli::recv_cmd::handle_forward_open` that decides whether
//! an open may exist, then registers it on the caller's shared per-peer mux.
//! The dial and its byte pumps stay in [`Mux::dial_and_serve`](crate::l2::Mux::dial_and_serve);
//! the caller still spawns that task, owns the parking map and re-drives a
//! parked open through this same function.
//!
//! Ordering is the security contract and is preserved from the CLI handler:
//! serving guard, transport, checked `u16` port, the access engine (a connect
//! to the port here, or a route to a non-loopback address), the per-device
//! `l2-allow.json` answer, then the
//! mux's capacity and collision rule. A policy denial is
//! returned for the caller's existing settle-then-evaluate parking; a mux
//! refusal is final and carries the exact `l2-close` the CLI sent.
//!
//! The library reads no file, environment or allowlist. The caller loads
//! `l2-allow.json` at the call site; the closure keeps that host/config
//! ownership while the ordering stays here.

use crate::conn::{Conn, dropped_no_transport};
use crate::l2::{self, Mux, MuxMap, OpenVerdict, PipeItem};
use crate::access_gate::{self, Verdict};
use crate::refusal::{Refusal, TUNNEL_OFF_REASON};
use tunlion_access::{Ask, Reason};
use filament_transport::net::Transport;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::mpsc;

/// The host-resolved inputs for one inbound forward frame.
///
/// `target_allowed` is a closure so the caller's file read happens only on the
/// admitted branch. It can only narrow: the engine has already allowed the
/// open, and the loopback rule remains in the mux.
pub struct ForwardConfig<'a> {
    /// Will this node accept inbound stream opens at all (`l2_enabled`)?
    pub l2_enabled: bool,
    /// The caller's per-device `l2-allow.json` answer for this target.
    pub target_allowed: &'a (dyn Fn(&str, &str, u16) -> bool + Send + Sync),
}

/// One admission decision.
pub enum ForwardAdmission {
    /// Admitted and registered on the caller's shared mux. The caller owns the
    /// dial task; [`Mux::dial_and_serve`](crate::l2::Mux::dial_and_serve) is
    /// unchanged and still sends the ack after the local dial succeeds.
    Accepted {
        sid: u32,
        host: String,
        port: u16,
        rx: mpsc::Receiver<PipeItem>,
        mux: Arc<Mux>,
    },
    /// Refused by the shell gate. The caller may hold it for identity proof via
    /// its existing `park_on_deny`; if it does not, it builds the close with
    /// [`ForwardDenial::close_frame`] and sends it.
    Denied(ForwardDenial),
    /// Refused by the shared mux (raw trust, loopback/allowlist, port, capacity
    /// or collision). Final: the exact close must be sent and nothing parked.
    Refused(ForwardRefusal),
    /// Nothing to send: serving is off (the tunnel-off close was sent here),
    /// the link has no transport, or the mux ignored a non-open/malformed frame.
    Ignored,
}

/// A policy denial that the receive driver's settle-then-evaluate path may park.
pub struct ForwardDenial {
    /// The sid echoed in the close; `0` when the frame had no usable sid.
    pub sid: u32,
    /// The refusal the initiator is told.
    pub refusal: Refusal,
    /// The refusal line.
    pub reason: String,
    /// Present only when the existing parking rule may consider the denial:
    /// a checked port and an L2-high-half sid.
    pub park: Option<ForwardPark>,
    /// The transport captured before the gate, so the caller sends on the same
    /// link the admission examined.
    pub transport: Arc<dyn Transport>,
}

/// The sid and reason the driver passes to `park_on_deny` unchanged.
pub struct ForwardPark {
    pub sid: u32,
    pub reason: String,
}

impl ForwardDenial {
    /// The exact `l2-close` for this denial.
    pub fn close_frame(&self) -> Value {
        self.refusal.close_frame(self.sid)
    }
}

/// What a forward to `target_host:port` asks the engine. A loopback target is
/// a connect to that port here; any other address is a route through this
/// device; a name that is not an address asks for nothing that can be granted.
/// Pure.
pub fn forward_ask(target_host: &str, port: u16) -> Option<Ask> {
    if target_host == "localhost" {
        return Some(access_gate::connect_ask(port));
    }
    let ip: std::net::IpAddr = target_host.parse().ok()?;
    if ip.is_loopback() {
        Some(access_gate::connect_ask(port))
    } else {
        Some(Ask::Route(ip))
    }
}

/// A final refusal produced by the mux, with the exact frame the CLI sent.
pub struct ForwardRefusal {
    pub sid: u32,
    pub reason: String,
    pub close: Value,
    pub transport: Arc<dyn Transport>,
}

/// Admit one inbound forward frame and register an accepted stream on the
/// caller's shared mux.
///
/// `MuxMap` is caller-owned and must be the same table every L2 sector uses: a
/// private mux would split the SID namespace and the close/ack path.
pub async fn admit_forward_open(
    conn: &mut Conn,
    pid: &str,
    v: &Value,
    muxes: &mut MuxMap,
    cfg: &ForwardConfig<'_>,
) -> ForwardAdmission {
    // The live arm denies an l2-open when serving is off BEFORE this function is
    // reached, but a PARKED open is re-driven straight here, bypassing that
    // guard. Apply it here too so "re-drive re-gathers every input" holds for
    // the L2 switch. The guard is OPENS ONLY: a peer's l2-close for a stream WE
    // opened is the one message an L2-off node must still act on.
    if !cfg.l2_enabled && v["type"].as_str() != Some("l2-close") {
        if let (Some(t), Some(sid)) = (conn.transport_of(pid), v["sid"].as_u64()) {
            let _ = t
                .send_control(&json!({
                    "type": "l2-close",
                    "sid": sid,
                    "err": TUNNEL_OFF_REASON,
                }))
                .await;
        }
        return ForwardAdmission::Ignored;
    }

    let Some(t) = conn.transport_of(pid) else {
        dropped_no_transport(conn.log.as_ref(), pid, "forward open");
        return ForwardAdmission::Ignored;
    };
    let host = conn.host.clone();

    // Ports arrive as u64; a value that does not fit u16 is not addressable, so
    // deny rather than truncate it into a different port. Parsed BEFORE the
    // gate and any park: an out-of-range port is not an identity question.
    let parsed_port = v["rport"]
        .as_u64()
        .or_else(|| v["port"].as_u64())
        .and_then(|p| u16::try_from(p).ok());
    let (reach_port, port_ok) = match parsed_port {
        Some(p) => (p, true),
        None => (0, false),
    };

    let denial = if v["type"].as_str() != Some("l2-open") {
        None
    } else {
        let target_host = v["host"].as_str().unwrap_or("127.0.0.1");
        let verdict = match forward_ask(target_host, reach_port) {
            Some(ask) => access_gate::decide_link(conn, pid, &ask),
            None => Verdict::refused(Reason::NoGrant),
        };
        let as_name = conn.link(pid).and_then(|l| l.verified_name.clone());
        let mut refusal = Refusal::from_verdict(verdict, "forward", as_name);
        if !port_ok {
            refusal.reason = "port out of range".to_string();
        }
        // port_ok is ANDed last: an out-of-range port denies even for a granted
        // peer (there is nothing valid to open).
        (!(verdict.allowed && port_ok)).then_some(refusal)
    };

    if let Some(refusal) = denial {
        // wire_sid (not a wrapping cast) so the close names the real sid; 0
        // only if absent/out-of-range.
        let sid = l2::wire_sid(v).unwrap_or(0);
        let reason = refusal.reason.clone();
        // Settle-then-evaluate eligibility: only a good port and an L2-high-half
        // sid could ever be re-driven.
        let park = (port_ok && l2::is_l2_sid(sid)).then(|| ForwardPark {
            sid,
            reason: reason.clone(),
        });
        return ForwardAdmission::Denied(ForwardDenial {
            sid,
            refusal,
            reason,
            park,
            transport: t,
        });
    }

    // Opt-in gateway: a non-loopback target is allowed only when the operator's
    // l2-allow.json lists it for this device (or "*"). Loopback ignores this
    // (the mux's check), but the caller's answer is computed for every admitted
    // open just as before.
    let allow_nonloopback = {
        let target_host = v["host"].as_str().unwrap_or("127.0.0.1");
        // Same truncation rule as the gate above: an out-of-range port matches
        // no allowlist entry.
        let port = v["rport"]
            .as_u64()
            .or_else(|| v["port"].as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        let name = conn
            .link(pid)
            .and_then(|l| l.verified_name.clone())
            .unwrap_or_default();
        (cfg.target_allowed)(&name, target_host, port)
    };
    let mux = muxes
        .entry(pid.to_owned())
        .or_insert_with(|| Mux::new(t.clone(), host))
        .clone();
    match mux.accept_control(v, allow_nonloopback).await {
        OpenVerdict::Accept {
            sid,
            host,
            port,
            rx,
        } => ForwardAdmission::Accepted {
            sid,
            host,
            port,
            rx,
            mux,
        },
        OpenVerdict::Deny { sid, err } => ForwardAdmission::Refused(ForwardRefusal {
            sid,
            reason: err.to_string(),
            close: json!({ "type": "l2-close", "sid": sid, "err": err }),
            transport: t,
        }),
        OpenVerdict::Ignore => ForwardAdmission::Ignored,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loopback_forward_is_a_connect_and_anything_else_a_route() {
        assert_eq!(forward_ask("127.0.0.1", 22), Some(access_gate::connect_ask(22)));
        assert_eq!(forward_ask("::1", 22), Some(access_gate::connect_ask(22)));
        assert_eq!(forward_ask("localhost", 8096), Some(access_gate::connect_ask(8096)));
        assert_eq!(forward_ask("192.168.1.10", 22), Some(Ask::Route("192.168.1.10".parse().unwrap())));
        assert_eq!(forward_ask("nas.lan", 22), None, "a name is never granted by itself");
    }
}
