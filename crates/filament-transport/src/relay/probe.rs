//! Step 0 of docs/design/quic-over-turn.md: what a TURN server actually does
//! with the four things relayed QUIC depends on.
//!
//! | Question | How the probe answers it |
//! | --- | --- |
//! | DONT-FRAGMENT | Allocate with it; a 420 means unsupported, then allocate without |
//! | ChannelBind | Two allocations bind a channel to each other's relayed address |
//! | Relay to relay | ChannelData both ways between the two relayed addresses, and whether it arrives as ChannelData (not a Data indication) |
//! | Expiry at refresh | An allocation made with a credential that expires soon; after it expires, a Refresh and a ChannelBind with the same username |
//!
//! plus the raw rate one allocation carries to the other at a paced target, the
//! ceiling the relayed-QUIC throughput gate is measured against.
//!
//! The same [`run`] is the in-process gate (`relay::tests`, against
//! `turn::server`) and the live check against our coturn and Cloudflare
//! (`relay::tests::live_probe`, ignored, fed from a credentials file).

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime};

use super::turn_client::{Credentials, Inbound, TurnClient, TurnError, FIRST_CHANNEL};

/// What to probe and how hard.
#[derive(Debug, Clone)]
pub struct Config {
    pub server: SocketAddr,
    pub creds: Credentials,
    /// A credential that expires soon, for the expiry question. `None` skips it.
    pub short: Option<(Credentials, SystemTime)>,
    /// Paced send rate for the throughput row, bytes a second.
    pub rate: u64,
    /// How long the throughput row sends.
    pub flood: Duration,
    /// Payload per packet: a QUIC datagram's size.
    pub packet: usize,
    /// Packets each way in the relay-to-relay row.
    pub pings: usize,
    /// The receiver of the paced send answers every 20 ms, as QUIC acks.
    pub acks: bool,
}

/// One answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It worked; the words say what was seen.
    Ok(String),
    /// The server refused with this code.
    Refused(u16),
    /// Anything else (a timeout, nothing arrived).
    Failed(String),
}

impl Outcome {
    pub fn ok(&self) -> bool {
        matches!(self, Outcome::Ok(_))
    }

    fn of<T>(r: &Result<T, TurnError>, ok: impl FnOnce(&T) -> String) -> Outcome {
        match r {
            Ok(v) => Outcome::Ok(ok(v)),
            Err(TurnError::Refused { code, .. }) => Outcome::Refused(*code),
            Err(e) => Outcome::Failed(e.to_string()),
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Ok(s) => write!(f, "ok: {s}"),
            Outcome::Refused(c) => write!(f, "refused {c}"),
            Outcome::Failed(s) => write!(f, "failed: {s}"),
        }
    }
}

/// The paced send's result.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rate {
    pub sent: u64,
    pub received: u64,
    pub secs: f64,
    /// Socket errors on the sending side (an ICMP error surfaces as one on a
    /// connected UDP socket) and on the receiving side.
    pub send_errors: u64,
    pub recv_errors: u64,
}

impl Rate {
    /// Received megabytes (10^6) a second.
    pub fn mb_per_s(&self) -> f64 {
        self.received as f64 / self.secs.max(1e-9) / 1e6
    }

    /// Fraction of the sent bytes that never arrived.
    pub fn loss(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        1.0 - self.received as f64 / self.sent as f64
    }
}

/// Every answer, by row.
#[derive(Debug, Clone)]
pub struct Report {
    pub server: SocketAddr,
    pub dont_fragment: Outcome,
    pub relayed: Option<(SocketAddr, SocketAddr)>,
    pub lifetime: Option<Duration>,
    pub channel_bind: Outcome,
    /// `a` to `b`, then `b` to `a`.
    pub relay_to_relay: (Outcome, Outcome),
    pub rate: Option<Rate>,
    /// Relay to relay pings again 2 s after the paced send: whether a relay
    /// that stopped forwarding during it forwards again.
    pub after_rate: Option<Outcome>,
    /// The same paced send from an allocation to a plain UDP socket on this
    /// host (its address as the server saw it), with the plain socket acking.
    /// Tells a relay-to-relay limit apart from a per-allocation one.
    pub rate_to_plain: Option<Rate>,
    pub refresh_after_expiry: Option<Outcome>,
    pub bind_after_expiry: Option<Outcome>,
    pub release: Outcome,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "| Question | {} |", self.server)?;
        writeln!(f, "| --- | --- |")?;
        writeln!(f, "| DONT-FRAGMENT | {} |", self.dont_fragment)?;
        match self.relayed {
            Some((a, b)) => writeln!(
                f,
                "| Allocations | {a}, {b}, lifetime {:?} |",
                self.lifetime.unwrap_or_default()
            )?,
            None => writeln!(f, "| Allocations | none |")?,
        }
        writeln!(f, "| ChannelBind | {} |", self.channel_bind)?;
        writeln!(f, "| Relay to relay, a to b | {} |", self.relay_to_relay.0)?;
        writeln!(f, "| Relay to relay, b to a | {} |", self.relay_to_relay.1)?;
        match self.rate {
            Some(r) => writeln!(
                f,
                "| Paced rate | {:.2} MB/s received, {:.2} % loss ({} of {} bytes in {:.1} s; socket errors {} sending, {} receiving) |",
                r.mb_per_s(),
                r.loss() * 100.0,
                r.received,
                r.sent,
                r.secs,
                r.send_errors,
                r.recv_errors
            )?,
            None => writeln!(f, "| Paced rate | not measured |")?,
        }
        if let Some(o) = &self.after_rate {
            writeln!(f, "| Relay to relay, 2 s after the paced send | {o} |")?;
        }
        match self.rate_to_plain {
            Some(r) => writeln!(
                f,
                "| Paced rate, relay to plain peer | {:.2} MB/s received, {:.2} % loss ({} of {} bytes in {:.1} s) |",
                r.mb_per_s(),
                r.loss() * 100.0,
                r.received,
                r.sent,
                r.secs
            )?,
            None => writeln!(f, "| Paced rate, relay to plain peer | not measured |")?,
        }
        let skip = || "not run (no short credential)".to_string();
        writeln!(
            f,
            "| Refresh after expiry | {} |",
            self.refresh_after_expiry
                .as_ref()
                .map_or_else(skip, |o| o.to_string())
        )?;
        writeln!(
            f,
            "| ChannelBind after expiry | {} |",
            self.bind_after_expiry
                .as_ref()
                .map_or_else(skip, |o| o.to_string())
        )?;
        writeln!(f, "| Release (Refresh 0) | {} |", self.release)
    }
}

/// Run every row against `cfg.server`. Not written yet: the gate below is red.
pub async fn run(cfg: &Config) -> Result<Report, TurnError> {
    let _ = (cfg, FIRST_CHANNEL, Instant::now(), SystemTime::now());
    let _: Option<(Inbound, TurnClient)> = None;
    Err(TurnError::Protocol("the step-0 probe is not written yet".into()))
}
