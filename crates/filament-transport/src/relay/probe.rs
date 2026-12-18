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

/// Allocate, asking for DONT-FRAGMENT first when `try_df`. Returns the
/// allocation and the DONT-FRAGMENT row.
async fn allocate(
    c: &mut TurnClient,
    try_df: bool,
) -> (Result<super::turn_client::Allocation, TurnError>, Outcome) {
    if try_df {
        match c.allocate(true, None).await {
            Ok(a) => return (Ok(a), Outcome::Ok("granted".into())),
            Err(TurnError::Refused { code: 420, .. }) => {
                return (c.allocate(false, None).await, Outcome::Refused(420));
            }
            Err(e) => {
                let row = Outcome::of::<()>(&Err(e.clone()), |_| String::new());
                return (Err(e), row);
            }
        }
    }
    (
        c.allocate(false, None).await,
        Outcome::Ok("not asked".into()),
    )
}

/// Send `n` numbered pings on `from`'s channel and count what `to` receives,
/// and in which form.
async fn pings(from: &mut TurnClient, to: &mut TurnClient, n: usize, tag: &str) -> Outcome {
    for i in 0..n {
        if let Err(e) = from
            .send_channel(FIRST_CHANNEL, format!("{tag}-{i}").as_bytes())
            .await
        {
            return Outcome::Failed(e.to_string());
        }
    }
    let (mut channel, mut indication) = (0usize, 0usize);
    let deadline = Instant::now() + Duration::from_secs(3);
    while channel + indication < n && Instant::now() < deadline {
        match to.recv(Duration::from_millis(500)).await {
            Ok(Some(Inbound::Channel { data, .. })) if data.starts_with(tag.as_bytes()) => {
                channel += 1
            }
            Ok(Some(Inbound::Indication { data, .. })) if data.starts_with(tag.as_bytes()) => {
                indication += 1
            }
            Ok(_) => {}
            Err(e) => return Outcome::Failed(e.to_string()),
        }
    }
    if channel + indication == 0 {
        return Outcome::Failed(format!("0 of {n} arrived"));
    }
    Outcome::Ok(format!(
        "{} of {n} arrived, {channel} as ChannelData, {indication} as Data indications",
        channel + indication
    ))
}

/// Paced send from `a` to `b` for `cfg.flood` at `cfg.rate`.
async fn paced(mut a: TurnClient, b: &mut TurnClient, cfg: &Config) -> (TurnClient, Rate) {
    let packet = cfg.packet.max(16);
    let per_packet = Duration::from_secs_f64(packet as f64 / cfg.rate.max(1) as f64);
    let flood = cfg.flood;
    let sender = tokio::spawn(async move {
        let payload = vec![0x5au8; packet];
        let start = Instant::now();
        let mut sent = 0u64;
        let mut errors = 0u64;
        let mut next = tokio::time::Instant::now();
        while start.elapsed() < flood {
            match a.send_channel(FIRST_CHANNEL, &payload).await {
                Ok(()) => sent += packet as u64,
                Err(_) => errors += 1,
            }
            next += per_packet;
            // Sleep only in whole milliseconds' worth of debt: tokio timers are
            // millisecond grained, so pacing is by burst within each tick.
            let now = tokio::time::Instant::now();
            if next > now + Duration::from_millis(1) {
                tokio::time::sleep_until(next).await;
            }
        }
        (a, sent, errors)
    });
    let start = Instant::now();
    let mut received = 0u64;
    let mut last = start;
    let mut recv_errors = 0u64;
    let mut acked = Instant::now();
    loop {
        // Answer like a QUIC receiver does: a small packet back every 20 ms.
        // Some relays forward a one-way flood for only a second or two.
        if cfg.acks && acked.elapsed() >= Duration::from_millis(20) {
            let _ = b.send_channel(FIRST_CHANNEL, &[0u8; 48]).await;
            acked = Instant::now();
        }
        match b.recv(Duration::from_millis(20)).await {
            Ok(Some(Inbound::Channel { data, .. }))
            | Ok(Some(Inbound::Indication { data, .. })) => {
                if data.len() == packet && data[0] == 0x5a {
                    received += data.len() as u64;
                    last = Instant::now();
                }
            }
            Ok(None) if start.elapsed() > flood => break,
            Ok(None) => {}
            Err(_) => {
                recv_errors += 1;
                if start.elapsed() > flood + Duration::from_secs(1) {
                    break;
                }
            }
        }
    }
    let (a, sent, send_errors) = sender.await.expect("sender task");
    let secs = last
        .duration_since(start)
        .as_secs_f64()
        .max(flood.as_secs_f64().min(1e-3));
    (
        a,
        Rate {
            sent,
            received,
            secs,
            send_errors,
            recv_errors,
        },
    )
}

/// Run every row against `cfg.server`. Never panics on a server's answer: a
/// refusal is a row, not an error.
pub async fn run(cfg: &Config) -> Result<Report, TurnError> {
    // The short credential's allocation is made first, while it is valid; its
    // questions are asked at the end, once it has expired.
    let mut short = match &cfg.short {
        Some((creds, expires)) => {
            let mut c = TurnClient::connect(cfg.server, creds.clone()).await?;
            let (rc, _) = allocate(&mut c, true).await;
            Some(rc.map(|_| (c, *expires)))
        }
        None => None,
    };
    let mut a = TurnClient::connect(cfg.server, cfg.creds.clone()).await?;
    let mut b = TurnClient::connect(cfg.server, cfg.creds.clone()).await?;
    let (ra, dont_fragment) = allocate(&mut a, true).await;
    let ra = ra?;
    let (rb, _) = allocate(&mut b, ra.dont_fragment).await;
    let rb = rb?;
    let mut report = Report {
        server: cfg.server,
        dont_fragment,
        relayed: Some((ra.relayed, rb.relayed)),
        lifetime: Some(ra.lifetime),
        channel_bind: Outcome::Failed("not run".into()),
        relay_to_relay: (
            Outcome::Failed("not run".into()),
            Outcome::Failed("not run".into()),
        ),
        rate: None,
        after_rate: None,
        rate_to_plain: None,
        refresh_after_expiry: None,
        bind_after_expiry: None,
        release: Outcome::Failed("not run".into()),
    };

    let ab = a.channel_bind(FIRST_CHANNEL, rb.relayed).await;
    let ba = b.channel_bind(FIRST_CHANNEL, ra.relayed).await;
    report.channel_bind = match (&ab, &ba) {
        (Ok(()), Ok(())) => Outcome::Ok("both ends bound".into()),
        (Err(e), _) | (_, Err(e)) => Outcome::of::<()>(&Err(e.clone()), |_| String::new()),
    };
    if report.channel_bind.ok() {
        report.relay_to_relay = (
            pings(&mut a, &mut b, cfg.pings, "a2b").await,
            pings(&mut b, &mut a, cfg.pings, "b2a").await,
        );
        if !cfg.flood.is_zero() {
            let (back, rate) = paced(a, &mut b, cfg).await;
            a = back;
            report.rate = Some(rate);
            tokio::time::sleep(Duration::from_secs(2)).await;
            while let Ok(Some(_)) = a.recv(Duration::from_millis(10)).await {}
            report.after_rate = Some(pings(&mut a, &mut b, cfg.pings, "late").await);
        }
    }

    if !cfg.flood.is_zero() {
        if let Some(mapped) = ra.mapped {
            report.rate_to_plain = to_plain(cfg, mapped.ip()).await.ok();
        }
    }

    match short.take() {
        Some(Ok((mut c, expires))) => {
            let wait = expires
                .duration_since(SystemTime::now())
                .unwrap_or_default()
                + Duration::from_secs(3);
            tokio::time::sleep(wait).await;
            let r = c.refresh(Duration::from_secs(600)).await;
            report.refresh_after_expiry = Some(Outcome::of(&r, |l| format!("granted {l:?}")));
            let r = c.channel_bind(FIRST_CHANNEL + 1, ra.relayed).await;
            report.bind_after_expiry = Some(Outcome::of(&r, |_| "bound".into()));
            let _ = c.refresh(Duration::ZERO).await;
        }
        Some(Err(e)) => {
            let row = Outcome::Failed(format!("allocation with the short credential: {e}"));
            report.refresh_after_expiry = Some(row.clone());
            report.bind_after_expiry = Some(row);
        }
        None => {}
    }

    let ra0 = a.refresh(Duration::ZERO).await;
    let rb0 = b.refresh(Duration::ZERO).await;
    report.release = match (&ra0, &rb0) {
        (Ok(_), Ok(_)) => Outcome::Ok("both released".into()),
        (Err(e), _) | (_, Err(e)) => Outcome::of::<()>(&Err(e.clone()), |_| String::new()),
    };
    Ok(report)
}

/// Paced send from a fresh allocation to a plain UDP socket on this host.
async fn to_plain(cfg: &Config, my_ip: std::net::IpAddr) -> Result<Rate, TurnError> {
    let mut a = TurnClient::connect(cfg.server, cfg.creds.clone()).await?;
    let (ra, _) = allocate(&mut a, false).await;
    let ra = ra?;
    let bind: SocketAddr = if my_ip.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .expect("literal");
    let plain = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| TurnError::Io(e.to_string()))?;
    let port = plain
        .local_addr()
        .map_err(|e| TurnError::Io(e.to_string()))?
        .port();
    a.channel_bind(FIRST_CHANNEL, SocketAddr::new(my_ip, port))
        .await?;
    let packet = cfg.packet.max(16);
    let per_packet = Duration::from_secs_f64(packet as f64 / cfg.rate.max(1) as f64);
    let flood = cfg.flood;
    let sender = tokio::spawn(async move {
        let payload = vec![0x5au8; packet];
        let start = Instant::now();
        let (mut sent, mut errors) = (0u64, 0u64);
        let mut next = tokio::time::Instant::now();
        while start.elapsed() < flood {
            match a.send_channel(FIRST_CHANNEL, &payload).await {
                Ok(()) => sent += packet as u64,
                Err(_) => errors += 1,
            }
            next += per_packet;
            if next > tokio::time::Instant::now() + Duration::from_millis(1) {
                tokio::time::sleep_until(next).await;
            }
        }
        let _ = a.refresh(Duration::ZERO).await;
        (sent, errors)
    });
    let start = Instant::now();
    let (mut received, mut recv_errors) = (0u64, 0u64);
    let mut last = start;
    let mut acked = Instant::now();
    let mut buf = vec![0u8; 2048];
    loop {
        if cfg.acks && acked.elapsed() >= Duration::from_millis(20) {
            let _ = plain.send_to(&[0u8; 48], ra.relayed).await;
            acked = Instant::now();
        }
        match tokio::time::timeout(Duration::from_millis(20), plain.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if n == packet => {
                received += n as u64;
                last = Instant::now();
            }
            Ok(Ok(_)) => {}
            Ok(Err(_)) => recv_errors += 1,
            Err(_) if start.elapsed() > flood + Duration::from_millis(500) => break,
            Err(_) => {}
        }
    }
    let (sent, send_errors) = sender.await.expect("sender task");
    let secs = last.duration_since(start).as_secs_f64().max(1e-3);
    Ok(Rate {
        sent,
        received,
        secs,
        send_errors,
        recv_errors,
    })
}
