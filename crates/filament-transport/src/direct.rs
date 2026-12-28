macro_rules! dlog {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug-logs")]
        eprintln!($($arg)*);
    };
}
// Rung-1 DIRECT CLI<->CLI transport over QUIC (quinn).
//
// Why this exists: WebRTC/ICE/STUN/TURN is browser machinery, two CLIs are
// full network stacks and, when either end is directly reachable, should dial
// each other with no relay tax. See docs/design-direct-cli-transport.md (the
// doc proposes Noise-over-TCP; we use QUIC instead: TLS encryption + multiplexed
// streams + connection migration for free).
//
// THE WHOLE PATH IS GATED behind `TUNLION_DIRECT=1` (see `direct_enabled`).
// Flag OFF ⇒ none of this code runs and the shipped WebRTC path is untouched.
//
// It is purely ADDITIVE: `DirectTransport` is a second `impl Transport`, so the
// transfer + L2 logic ride the SAME trait unchanged. On success the orchestrator
// hands back an `Arc<dyn Transport>` the caller injects as `Ev::ChannelReady`,
// exactly like the DataChannel path.
//
// Security (NON-NEGOTIABLE, must match DTLS, see the module's auth section):
// self-signed certs give an encrypted pipe but ZERO authentication. Trust is
// bound to the PAIR SECRET via an RFC-5705 TLS keying-material exporter: both
// peers derive the same session-unique value, HKDF the pair secret into an
// independent transport key, and exchange+verify an HMAC over (keying material ||
// direction). A relay that terminates TLS on each side gets DIFFERENT keying
// material → the MAC fails → reject + tear down. Wrong secret → MAC fails too.
// Constant-time compare. This is the same channel-binding idea as the C20 DTLS
// fingerprint proof, applied to QUIC.

pub(crate) use tunlion_lan::wire::hmac_sha256 as hmac_sha256_raw;
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use quinn::{Endpoint, ReadError, RecvStream, SendStream};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::SignatureScheme;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;

use crate::net::{AttemptId, SourceId, Transport};

/// Opt-in gate. The ENTIRE direct path is dead unless this is set; default
/// behaviour (WebRTC) is byte-for-byte unchanged. CHECKPOINT before promoting.
///
/// Item 3: `TUNLION_L2=1` ALSO implies direct. The L2/ssh use-case needs
/// reliable CLI<->CLI and WebRTC is too flaky cross-machine (it gets "stuck
/// while connecting" even over TURN), while direct-QUIC to a reachable peer is
/// rock-solid. A plain `up`/`send` WITHOUT TUNLION_L2 keeps the WebRTC default
/// byte-for-byte unchanged, the file-transfer hard rule.
pub fn direct_enabled() -> bool {
    // Default ON. Opt out with TUNLION_DIRECT=0.
    std::env::var("TUNLION_DIRECT").map(|v| v != "0").unwrap_or(true)
        || std::env::var("TUNLION_L2").map(|v| v == "1").unwrap_or(false)
}

/// Test-only: force the direct race to fail (simulate a blocked direct path)
/// so the fallback gate can assert WebRTC still completes WITH the flag ON.
/// `1` blocks for the process's life; `file:<path>` blocks while that file
/// exists, read at each race, so a gate can unblock a running daemon (the
/// relayed-to-direct upgrade gate). Not a product knob, only gates set it.
fn test_block() -> bool {
    match std::env::var("TUNLION_DIRECT_TEST_BLOCK") {
        Ok(v) if v == "1" => true,
        Ok(v) => v.strip_prefix("file:").is_some_and(|p| std::path::Path::new(p).exists()),
        Err(_) => false,
    }
}

/// Test-only: `TUNLION_TEST_DIRECT_DELAY_MS=N` holds an authenticated direct
/// link for N ms before it is announced, modelling a slow direct-QUIC setup (a
/// cross-network race that takes over a second to win). The make-before-break
/// gates use it to show a code transfer starts, and can finish, on the serving
/// WebRTC link instead of waiting for QUIC. Like `TUNLION_DIRECT_TEST_BLOCK`,
/// only gate scripts set it.
pub async fn test_setup_delay() {
    let ms = std::env::var("TUNLION_TEST_DIRECT_DELAY_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0);
    if let Some(ms) = ms {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

/// Bug 2 PROOF hook (test-only): `TUNLION_DIRECT_TEST_DIE_AT=<bytes>` forces
/// the FIRST established direct transport's QUIC connection to DIE (structurally
/// error, dead=true) after N cumulative bytes of file data have been written
/// across all send_frame calls. One-shot via process-global latch: only the
/// first transport dies; the re-dial (the ladder's rung-c repair) streams
/// normally and recovers.
static DIED_ONCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static TOTAL_DIRECT_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn die_after_bytes() -> Option<u64> {
    std::env::var("TUNLION_DIRECT_TEST_DIE_AT")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
}

/// P0 stall-detector PROOF hook (test-only): `TUNLION_TEST_FREEZE_AFTER_BYTES=N`
/// makes the FIRST direct transport's data path go silently dark after it has
/// written ~N bytes of *file data*, `send_frame` parks forever while the QUIC
/// connection stays UP and CONTROL frames keep flowing. That is the exact
/// "open channel, zero data bytes" black-hole (the Pixel-at-0% hang / a NAT
/// rebind that strands only the data 5-tuple), reproduced deterministically.
///
/// It is ONE-SHOT across the process (a process-global latch): once one
/// transport has frozen, a *fresh* transport built by the correction ladder's
/// in-place repair (rung c) is NOT frozen, so the test proves the stall is
/// both DETECTED and AUTO-RECOVERED on the re-dialled path, not merely detected.
/// Never a product knob; only the data-path-freeze sim sets it. Compiled in ONLY
/// under `--features test-hooks`, stripped from default/release builds.
/// Slow-data-path hook (test-only): `TUNLION_TEST_DATA_LANE_DELAY_MS` holds
/// each frame read off the peer's data lane for that long before it is handed
/// on, while the control lane is read at once. It reproduces, on loopback, a
/// path where data is still in flight when the stream's close is sent (the
/// exec-stream gate's W3). 0 without `--features test-hooks`.
fn data_lane_delay_ms() -> u64 {
    #[cfg(all(test, feature = "test-hooks"))]
    if let Some(ms) = TEST_DATA_LANE_DELAY_MS.with(|c| c.get()) {
        return ms;
    }
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("TUNLION_TEST_DATA_LANE_DELAY_MS").ok().and_then(|v| v.parse::<u64>().ok()) {
        return ms;
    }
    0
}

#[cfg(feature = "test-hooks")]
fn freeze_after_bytes() -> Option<u64> {
    std::env::var("TUNLION_TEST_FREEZE_AFTER_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
}

/// P1 relay-fallback PROOF hook (test-only): `TUNLION_TEST_FREEZE_PERSIST=1`
/// makes the data-path freeze PERSISTENT instead of one-shot, EVERY fresh direct
/// transport (including the correction ladder's rung-c re-dials) freezes after the
/// byte threshold. So the direct/in-place-repair ladder can never recover; it
/// EXHAUSTS, and the only way the transfer completes is the rung-(d) escalation
/// to the TURN relay (a WebRTC path that doesn't ride this direct-QUIC freeze).
/// This is how the relay-fallback gate forces the exact "direct can't, relay can"
/// condition deterministically. Only that sim sets it. Compiled in ONLY under
/// `--features test-hooks`, stripped from default/release builds.
#[cfg(feature = "test-hooks")]
fn freeze_persist() -> bool {
    std::env::var("TUNLION_TEST_FREEZE_PERSIST").map(|v| v == "1").unwrap_or(false)
}

/// P5 (GAP-6) relay->direct UPGRADE PROOF hook (test-only):
/// `TUNLION_TEST_DIRECT_UNBLOCK_MS=N` LIFTS the persistent direct freeze for any
/// transport born after N ms of process uptime. So the timeline is: early direct
/// transports freeze (the peer falls to relay, rung d), then, once the prober
/// dials a FRESH direct standby after the unblock moment, that late transport is
/// NOT frozen and carries data, letting the prober VERIFY + UPGRADE back to
/// direct. Unset ⇒ no lift (the freeze persists forever, as P1's gate needs).
/// Compiled in ONLY under `--features test-hooks`, stripped from release.
#[cfg(feature = "test-hooks")]
fn direct_unblock_after_ms() -> Option<u64> {
    #[cfg(test)]
    if let Some(after) = TEST_UNBLOCK_AFTER_MS.with(|c| c.get()) {
        return Some(after);
    }
    std::env::var("TUNLION_TEST_DIRECT_UNBLOCK_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
}

/// P5 (GAP-6) NO-FLAP PROOF hook (test-only): `TUNLION_TEST_DIRECT_FLAKY=1`
/// makes a post-unblock direct standby CONNECT and move a little data, then
/// RE-FREEZE almost immediately, modelling a flaky direct path that comes up but
/// won't hold. The verify-before-upgrade guard must catch this and DISCARD the
/// standby (stay on relay), never flapping relayed<->direct. With this set, the
/// unblock lift is GRANTED for connection (so the standby forms) but the transport
/// re-freezes after a tiny byte threshold. Compiled in ONLY under
/// `--features test-hooks`, stripped from release.
#[cfg(feature = "test-hooks")]
fn direct_flaky_upgrade() -> bool {
    std::env::var("TUNLION_TEST_DIRECT_FLAKY").map(|v| v == "1").unwrap_or(false)
}

/// Test hook (`TUNLION_TEST_DIRECT_LOSS_STAMP_DELAY_MS`): the reader waits
/// this long before it records a lost path, so the loop's verdict, which
/// reads the connection's close directly, ends the link first. That is the
/// order direct-flap F1 met by 2 ms on f89821ccd; here it is the order every
/// time.
async fn test_hold_loss_stamp() {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("TUNLION_TEST_DIRECT_LOSS_STAMP_DELAY_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
    {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

/// #892 DIRECT-FLAP PROOF hook (test-only): `TUNLION_TEST_DIRECT_DIE_AFTER_MS=N`
/// drops every PRIMARY direct path N ms after it is born, the way a carrier
/// NAT that only honours the punch drops it: the far end sees the same loss.
/// `TUNLION_TEST_DIRECT_DIE_UNTIL_MS=M` exempts transports born after M ms of
/// process uptime, so the network "heals" and a later upgrade probe's standby
/// holds. Unset: no drop. Compiled in ONLY under `--features test-hooks`.
#[cfg(feature = "test-hooks")]
fn test_path_drop_after_ms(born_ms: u64) -> Option<u64> {
    let after = std::env::var("TUNLION_TEST_DIRECT_DIE_AFTER_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)?;
    let until = std::env::var("TUNLION_TEST_DIRECT_DIE_UNTIL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok());
    match until {
        Some(until) if born_ms >= until => None,
        _ => Some(after),
    }
}

/// The application close code the path-drop hook closes with. Both ends read
/// it as a LOST path (`is_test_path_drop`), not a close either end chose, so
/// both ends' flap memory sees what a real idle timeout shows them.
#[cfg(feature = "test-hooks")]
const TEST_PATH_DROP_CODE: u32 = 0x7e57_892;

#[cfg(feature = "test-hooks")]
fn arm_test_path_drop(
    conn: &quinn::Connection,
    born_ms: u64,
    lost_at_ms: &Arc<std::sync::atomic::AtomicU64>,
) {
    let Some(after) = test_path_drop_after_ms(born_ms) else {
        return;
    };
    let conn = conn.clone();
    let lost_at_ms = lost_at_ms.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(after)).await;
        if conn.close_reason().is_some() {
            return;
        }
        eprintln!("[test] direct path drop after {after} ms (TUNLION_TEST_DIRECT_DIE_AFTER_MS)");
        // This end lost the path too; its reader will see LocallyClosed.
        let _ = lost_at_ms.compare_exchange(
            0,
            now_ms().max(1),
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        );
        conn.close(TEST_PATH_DROP_CODE.into(), b"test path drop");
    });
}

#[cfg(feature = "test-hooks")]
fn is_test_path_drop(e: &quinn::ReadExactError) -> bool {
    let code = match e {
        quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(
            quinn::ConnectionError::ApplicationClosed(c),
        )) => c.error_code,
        _ => return false,
    };
    code == quinn::VarInt::from_u32(TEST_PATH_DROP_CODE)
}


/// P5 (GAP-6): tiny byte threshold after which a FLAKY post-unblock standby
/// re-freezes (enough to connect + look alive for a beat, far less than the
/// verify window needs to confirm sustained progress).
#[cfg(feature = "test-hooks")]
const FLAKY_REFREEZE_BYTES: u64 = 4_096;

/// Process-global "a transport has already frozen once" latch (see
/// `freeze_after_bytes`). `false` until the first transport freezes; once `true`
/// every later transport streams normally, so rung-c's fresh dial recovers.
/// Test-only, stripped from default/release builds.
#[cfg(feature = "test-hooks")]
static FROZE_ONCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Total budget for the whole direct attempt before falling back to WebRTC.
pub const DIRECT_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// The race's budget once the path has ANSWERED: a QUIC handshake with the
/// peer completed, so packets cross both ways and the peer's endpoint is ours.
/// Only the authentication (a few round trips) is left, and on a lossy,
/// high-RTT path that can take longer than `DIRECT_BUDGET`: at 800 ms RTT and
/// 20 % loss each way the handshake plus authentication took 4 to 8 s, the
/// race gave up at 5 s, and the connection that authenticated a moment later
/// was refused as `attempt retired`. The send then rode a WebRTC data channel
/// whose SCTP moved a few hundred bytes a second on that path, against 50 to
/// 80 KiB/s on the direct link (cold sends on send-slow-lossy-link). A path
/// that never answers (UDP blocked, wrong address) still gives up at
/// `DIRECT_BUDGET`: the extension needs a completed handshake.
pub const DIRECT_ANSWERED_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

/// ALPN, distinguishes our QUIC app; both ends must agree. The one direct
/// link protocol: a primary link carries a data lane beside its control
/// stream (`crate::lane::has_data_lane`). Both ends offer and accept this
/// ALPN alone, so a build of an older protocol (`filament-direct/1`, one
/// stream; `filament-direct/2`, one data lane that reads only the first
/// stream the peer opens) fails the handshake (`version_refusal`) instead of
/// linking and losing every frame sent on a lane it never reads.
pub(crate) const ALPN: &[u8] = b"filament-direct/3";
/// Local pairing carrier, served on the same LAN listener. A distinct ALPN
/// keeps the frozen direct handshake byte-for-byte unchanged: a peer that
/// offers only the direct ALPN can never be mistaken for a pairing link.
pub(crate) const PAIR_ALPN: &[u8] = b"filament-pair/1";
// PROTOCOL LITERAL: frozen, do not rename (ALPN above, and these two):
// both ends of a direct link derive and check these exact bytes.
const TRANSPORT_KEY_INFO: &[u8] = b"filament-direct-transport-v1";
const KEYING_MATERIAL_LABEL: &[u8] = b"filament-direct-auth";
/// Local pairing binds its SPAKE2 confirmation to this QUIC session with a
/// separate exporter label, so a direct-link binding can never be reused.
const PAIR_KEYING_MATERIAL_LABEL: &[u8] = b"filament-pair-v1";

/// Max app payload per send_frame on the direct-QUIC path. QUIC streams are
/// byte-streams with no datagram cap, so larger frames just mean fewer
/// send_frame calls and, more importantly, far fewer chunks through the
/// receiver's single event-loop consumer (record_range + seek + write) per
/// byte. 1 MiB keeps that per-chunk overhead ~17x lower than the old 60 KiB.
pub const MAX_DIRECT_PAYLOAD: usize = 1024 * 1024;

// =========================================================== crypto helpers ==

/// HKDF-SHA256 to a 32-byte transport key. The pair secret already keys two
/// other primitives (the C20 proof HMAC and the public channel hash); feeding
/// the raw secret into a third is cross-context reuse. Derive an INDEPENDENT
/// key (design doc §Key derivation). Single-block expand (32B ≤ hashlen).
pub fn transport_key(secret: &str) -> [u8; 32] {
    // Extract: PRK = HMAC(salt=0, ikm=secret)
    let prk = hmac_sha256_raw(&[0u8; 32], secret.as_bytes());
    // Expand: T(1) = HMAC(PRK, info || 0x01)
    let mut info = TRANSPORT_KEY_INFO.to_vec();
    info.push(0x01);
    hmac_sha256_raw(&prk, &info)
}

/// Constant-time equality (no `subtle` dep). XOR-accumulate; the loop runs the
/// full length regardless of where the first difference is.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

mod candidates;
mod datagrams;
mod handshake;
/// The WireGuard preshared key exported from a direct link.
pub mod wg_psk;
use candidates::{dials_claimed, record_observed_ip};
pub(crate) use candidates::{local_ips, PubIpEntry};
pub use candidates::{
    gather_candidates, local_ip_snapshot, local_ip_snapshot_with_context, observed_public_ip, warm_public_ip,
    OVERLAY_PREFIXES,
};
pub(crate) use handshake::{
    auth_tag, authenticate, handshake_error, keying_material, pair_client_config, pairing_keying_material,
    server_config_lan,
};
pub use handshake::{DROP_CLOSE_GRACE, IDLE_TIMEOUT, INITIAL_RTT, STREAM_WINDOW, bind_endpoint, bind_endpoint_with_context, counted_endpoint, release_bound, client_config, initial_mtu, kx_refusal, negotiated_group, server_config, version_refusal, HandshakeRefused, VERSION_REFUSAL_LINE, DATAGRAM_OVERHEAD, L3_MTU};

/// The endpoint a direct race binds: a real quinn endpoint, or under `sim`
/// a simulated port.
#[cfg(not(feature = "sim"))]
pub type BoundEndpoint = Endpoint;

#[cfg(feature = "sim")]
#[derive(Clone)]
pub enum BoundEndpoint {
    Real(Endpoint),
    Sim { port: u16 },
}

#[cfg(feature = "sim")]
#[derive(Clone)]
pub struct SimDirectRaceReq {
    pub local_port: u16,
    pub peer_cands: Vec<String>,
    pub secret: String,
    pub peer_id: String,
    pub attempt: AttemptId,
    pub my_uid: String,
    pub peer_uid: String,
    pub my_id: String,
    pub tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    pub route: String,
}

#[cfg(feature = "sim")]
#[async_trait]
pub trait DirectBackend: Send + Sync {
    async fn gather_candidates(&self, server: &str, port: u16) -> (Vec<String>, Option<String>);
    fn bind_port(&self) -> Result<u16>;
    async fn race_connect(&self, req: SimDirectRaceReq) -> Option<UnreadTransport>;
    fn local_ip_snapshot(&self) -> Vec<String>;
}

// ===================================================== direct-endpoint L3 (serve_tun)

/// serve_tun LISTEN: bind a QUIC server on `bind` and return the FIRST peer that
/// completes the PSK channel-binding auth. No signaling/pairing: the two ends
/// share `secret` out of band (the WireGuard model). The endpoint is kept alive
/// for the connection's lifetime.
///
/// DoS-hardened: each inbound connection is authenticated in its own task under a
/// timeout, so a peer that completes the QUIC handshake but then stalls (or sends
/// a bad tag) neither blocks `accept()` nor tears the listener down. Only a
/// genuinely authenticated peer is returned; everyone else is dropped silently.
pub async fn serve_tun_listen(bind: SocketAddr, secret: &[u8; 32]) -> Result<quinn::Connection> {
    let sock = UdpSocket::bind(bind).context("bind serve-tun listener")?;
    let ep = counted_endpoint(sock, Some(server_config()?))?;
    let secret = *secret;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<quinn::Connection>(1);
    loop {
        tokio::select! {
            // A candidate finished auth: keep it, let the rest of the in-flight
            // handshakes fall away (their tasks end and drop their connections).
            Some(conn) = rx.recv() => {
                keep_endpoint_alive(ep, &conn, "serve-tun", None);
                return Ok(conn);
            }
            incoming = ep.accept() => {
                let Some(incoming) = incoming else {
                    return Err(anyhow!("listener closed before a peer authenticated"));
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let ok = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                        let conn = incoming.await.map_err(|e| handshake_error(e, "serve-tun accept handshake"))?;
                        authenticate(&conn, &secret, false).await?;
                        Ok::<_, anyhow::Error>(conn)
                    })
                    .await;
                    if let Ok(Ok(conn)) = ok {
                        let _ = tx.send(conn).await;
                    }
                });
            }
        }
    }
}

/// serve_tun CONNECT: dial `peer`, run the PSK auth, return the connection.
/// Retries briefly so the connector can start before, or alongside, the listener
/// (the lab and most setups don't guarantee ordering).
pub async fn serve_tun_connect(peer: SocketAddr, secret: &[u8; 32]) -> Result<quinn::Connection> {
    let sock = UdpSocket::bind("0.0.0.0:0").context("bind serve-tun client")?;
    let ep = counted_endpoint(sock, None)?;
    let mut last = anyhow!("serve-tun connect: no attempt made");
    for _ in 0..8 {
        let attempt = async {
            let conn = ep.connect(peer, "filament-direct")?.await.map_err(|e| handshake_error(e, "serve-tun dial handshake"))?;
            authenticate(&conn, secret, true).await?;
            Ok::<_, anyhow::Error>(conn)
        };
        match attempt.await {
            Ok(conn) => {
                keep_endpoint_alive(ep, &conn, "serve-tun", None);
                return Ok(conn);
            }
            Err(e) => {
                last = e;
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            }
        }
    }
    Err(last.context("serve-tun connect failed after retries"))
}

/// The endpoint lives exactly as long as `conn`, the connection it was bound
/// for: a detached waiter holds it until that connection closes, then closes
/// it, and every other connection on it with it.
///
/// Dropping the last handle does not end an endpoint: it stays until each of
/// its connections has ended, and a connection left on it (a race leg the
/// peer dialed into this endpoint) is not closed by anyone, so the endpoint
/// and its UDP socket outlived the link by the connection's idle timeout, one
/// socket per rebuilt link (idle-cpu gate I3).
///
/// When the connection ends it says so with the endpoint's port, `owner` and
/// the time by which the socket must be freed ([`release_bound`]), so a gate
/// can hold each ended link to its census line ("direct socket freed").
///
/// `lost_at_ms` is the link's record of how its path ended
/// ([`record_path_end`]): the watcher writes it from the reason the connection
/// ended with BEFORE it closes the endpoint. Closing the endpoint closes the
/// connection again and quinn then reports LocallyClosed to every later
/// reader: the far end of a dropped path read its own teardown as the end it
/// chose, and the death struck nothing (direct-flap, the second miss).
fn keep_endpoint_alive(
    ep: Endpoint,
    conn: &quinn::Connection,
    owner: &str,
    lost_at_ms: Option<Arc<std::sync::atomic::AtomicU64>>,
) {
    let c = conn.clone();
    let owner = owner.to_string();
    let raced = std::time::Instant::now();
    tokio::spawn(async move {
        let reason = c.closed().await;
        if let Some(lost_at) = &lost_at_ms {
            record_path_end(lost_at, &reason);
        }
        let port = ep.local_addr().map(|a| a.port()).unwrap_or(0);
        let at = crate::live::census_us();
        // The deadline this close sets: the drains it starts, at the PTOs
        // quinn derives (`release_bound`), counted from now.
        let release_by = at + release_bound(c.rtt(), raced.elapsed()).as_micros() as u64;
        crate::hooks::debug(&format!(
            "tunlion: direct link ended port={port} owner={owner} at_us={at} release_by_us={release_by}"
        ));
        #[cfg(debug_assertions)]
        crate::hooks::trace(&format!(
            "[KEEP-EP-CLOSE] conn_id={} ep={:?}: connection closed, closing its endpoint",
            c.stable_id(),
            ep.local_addr()
        ));
        ep.close(0u32.into(), b"link ended");
        drop(c);
        // Every connection on the endpoint has drained: quinn no longer holds
        // the socket for any of them. What frees it from here is the last
        // handle letting go (this one, and the link's transport), not a timer.
        ep.wait_idle().await;
        crate::hooks::debug(&format!(
            "tunlion: direct endpoint drained port={port} at_us={}",
            crate::live::census_us()
        ));
    });
}

// ============================================================= DirectTransport

/// `impl Transport` over an AUTHENTICATED QUIC connection. Control + data ride
/// ONE bidirectional stream, framed exactly like the DataChannel wire:
///   control = a u32-BE length prefix + JSON text  (distinguished by a tag byte)
///   data    = a u32-BE length prefix + [u32-BE sid][payload]
/// We add a 1-byte kind tag (0=control,1=data) + 4-byte length so the reader
/// can demux a byte-stream back into discrete messages (QUIC has no message
/// boundaries the way SCTP/DataChannel does).
/// How long one write may make no progress before the link is declared dead.
/// Control frames are small, so a long stall on one means the send stream is
/// blocked behind a peer that stopped reading; data frames get longer, because
/// a slow receiver legitimately parks a large frame on flow control.
/// `TUNLION_DIRECT_WRITE_STALL_MS` overrides both (gates).
pub(crate) fn write_stall_budget(kind: u8) -> std::time::Duration {
    #[cfg(test)]
    {
        let o = TEST_STALL_MS.with(|c| c.get());
        if o > 0 {
            return std::time::Duration::from_millis(o);
        }
    }
    if let Some(ms) = std::env::var("TUNLION_DIRECT_WRITE_STALL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|ms| *ms > 0)
    {
        return std::time::Duration::from_millis(ms);
    }
    if kind == KIND_CONTROL {
        std::time::Duration::from_secs(10)
    } else {
        std::time::Duration::from_secs(30)
    }
}

/// How long a data write may make no progress before the link is declared
/// dead (`write_stall_budget` for a data frame). The sim models its writes on
/// it (`sim::net`).
pub fn data_write_stall_budget() -> std::time::Duration {
    write_stall_budget(KIND_DATA)
}

/// How many data stall budgets a data write may wait for the shared send lock.
const DATA_LOCK_WAIT_STALLS: u32 = 4;

/// How long a write may WAIT for the shared send lock before it gives up.
///
/// This is a backstop, not the liveness detector: every lock holder is
/// progress-bounded by `write_stall_budget`, so a holder stuck on a peer that
/// stopped reading closes the link and releases the lock within one stall
/// budget. What remains is a waiter queued behind writers that ARE moving bytes.
/// A control write waits at most the control budget, the same bound the daemon
/// event loop's control sends always had. A data write may wait several data
/// budgets, because on a slow link the frames queued ahead of it (up to
/// `MAX_DIRECT_PAYLOAD` each, from concurrent streams) legitimately take that
/// long. Scales with the same env/test overrides as `write_stall_budget`.
pub(crate) fn send_lock_budget(kind: u8) -> std::time::Duration {
    let stall = write_stall_budget(kind);
    if kind == KIND_CONTROL {
        stall
    } else {
        stall.saturating_mul(DATA_LOCK_WAIT_STALLS)
    }
}

#[cfg(test)]
thread_local! {
    static TEST_STALL_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Tests: the link's congestion window and round trip, as a slow path
    /// would report them (`path_rate`).
    static TEST_PATH: std::cell::Cell<Option<(u64, std::time::Duration)>> = const { std::cell::Cell::new(None) };
    /// Tests: `TUNLION_TEST_DIRECT_UNBLOCK_MS` and
    /// `TUNLION_TEST_DATA_LANE_DELAY_MS` for this thread only.
    static TEST_UNBLOCK_AFTER_MS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static TEST_DATA_LANE_DELAY_MS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub struct DirectTransport {
    conn: quinn::Connection,
    /// The connection rides a TURN allocation (a relayed QUIC link); set by
    /// the race that made it over a relay (`UnreadTransport::mark_relayed`),
    /// never read back from its route label (peerloop's `RouteKind` is the
    /// one reader of labels).
    relayed: std::sync::atomic::AtomicBool,
    /// The allocation of ours the link rides (`UnreadTransport::ride_allocation`).
    relay_socket: std::sync::OnceLock<Arc<crate::relay::socket::RelaySocket>>,
    datagrams: std::sync::OnceLock<datagrams::PrimaryDatagrams>,
    /// Where this link's datagrams went (`Transport::datagram_report`).
    dg: Arc<datagrams::DatagramCounters>,
    /// The owning loop's last pass; the datagram reader answers heartbeats only while it is fresh.
    progress: crate::heartbeat::LoopProgress,
    send: Arc<Mutex<SendStream>>,
    /// The interactive, background and bulk lanes (`crate::lane::lane_of`):
    /// each its own stream at its own priority, opened with its first frame,
    /// on a link with `lanes` only.
    lane_streams: [tokio::sync::OnceCell<Mutex<SendStream>>; 3],
    /// The lane each stream's data went on, so the message that ends the
    /// stream follows its data there (`Frame::Control { wrote_on }`).
    wrote_on: std::sync::Mutex<std::collections::HashMap<u32, Lane>>,
    /// The background lane's bytes within the last round trip
    /// (`lane::BackgroundWindow`, `lane::background_cap`).
    background: std::sync::Mutex<BackgroundWindow>,
    /// When the transport was made: the origin of `background`'s clock.
    made_at: crate::clock::Instant,
    /// The background lane's writer: frames queue here and one task writes
    /// them, paced, in order. A caller's timeout or cancel never leaves half a
    /// frame on the stream, and no caller waits for the pacing.
    background_queue: std::sync::OnceLock<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    /// This transport, for its background writer task.
    me: std::sync::Weak<DirectTransport>,
    /// The link carries a data lane, decided once by
    /// `crate::lane::has_data_lane` when the transport is made.
    lanes: bool,
    /// Immutable identity of this transport attempt, captured before the reader
    /// can enqueue any inbound event.
    source: SourceId,
    /// Authorization identity for primary direct readiness. None for workers.
    attempt: Option<AttemptId>,
    last_activity: Arc<std::sync::atomic::AtomicU64>,
    /// When the peer last delivered a data frame (`data_received_at_ms`), 0 never.
    data_heard: Arc<std::sync::atomic::AtomicU64>,
    dead: Arc<std::sync::atomic::AtomicBool>,
    /// #312: the peer cleanly ENDED its send half (FinishedEarly). Kept separate
    /// from `dead` because the two mean different things and only one of them is
    /// fatal: a one-shot WORKER whose peer finished is simply done, while a
    /// PRIMARY link that can never receive again must be re-established. Honoured
    /// by `is_dead()` for primary links ONLY -- a blunt `dead.store(true)` on the
    /// reader's EOF arms would tear a link down while it still owes a
    /// delivery-ack, which is why the comment at those arms says not to.
    rx_ended: Arc<std::sync::atomic::AtomicBool>,
    /// True for the race-winning PRIMARY transport, false for every one-shot
    /// WORKER transport. It decides whether `rx_ended` is fatal.
    primary: bool,
    /// The deterministic `polite` role for this link (opposite on the two ends);
    /// selects this end's L2 sid half so the two ends never collide.
    answerer: bool,
    /// The endpoint that created this transport. WORKER transports own their
    /// own endpoint (one per worker). The PRIMARY transport does NOT own the
    /// endpoint (it is shared). When the worker transport is dropped (via
    /// drop_link), the endpoint drops, closing all its connections.
    ep: Option<quinn::Endpoint>,
    /// Running count of file-data bytes this transport has written. Only read by
    /// the data-path-freeze PROOF hook (`freeze_after_bytes`); compiled out
    /// entirely unless `--features test-hooks` is set.
    #[cfg(feature = "test-hooks")]
    sent_data: std::sync::atomic::AtomicU64,
    /// PROOF hook: set once THIS transport's data path has gone dark, so EVERY
    /// subsequent `send_frame` on it parks too (a black-holed path stays dark,
    /// not just the one stream that tripped it), faithful to a NAT-rebind that
    /// strands the data 5-tuple. A fresh transport (rung c) has this clear.
    /// Compiled out entirely unless `--features test-hooks` is set.
    #[cfg(feature = "test-hooks")]
    frozen: std::sync::atomic::AtomicBool,
    /// Process-uptime (ms, `clock::now_ms`) at which THIS transport was born.
    /// `path_life` measures the path's lifetime from it (the direct flap
    /// memory). The P5 relay->direct upgrade gate also uses it with
    /// `TUNLION_TEST_DIRECT_UNBLOCK_MS` to LIFT the persistent freeze for
    /// transports born AFTER that moment, so the peer first falls to relay
    /// (early transports freeze) and then the prober's DIRECT standby (a late
    /// transport) actually carries data.
    born_ms: u64,
    /// `now_ms` at which the reader saw the network lose this path (idle
    /// timeout, reset, read error), or 0 while it has not. A close either end
    /// chose never sets it. See `Transport::path_life`.
    lost_at_ms: Arc<std::sync::atomic::AtomicU64>,
}

impl Drop for DirectTransport {
    fn drop(&mut self) {
        if let Some(Ok(addr)) = self.ep.as_ref().map(|e| e.local_addr()) {
            crate::hooks::debug(&format!(
                "tunlion: direct transport dropped port={} at_us={}",
                addr.port(),
                crate::live::census_us()
            ));
        }
        let ep_info = self.ep.as_ref().map(|e| format!("ep={:?}", e.local_addr())).unwrap_or_else(|| "ep=None".to_string());
        #[cfg(debug_assertions)]
        crate::hooks::trace(&format!("[DROP] DirectTransport stable_id={} answerer={} {ep_info} close_reason={:?}",
            self.conn.stable_id(), self.answerer, self.conn.close_reason()));
    }
}

/// Test-hooks (`TUNLION_TEST_LATMARK`): marks an exec's control frames where
/// QUIC takes them (`quic-send-start`, before the lane's send lock;
/// `quic-sent`, written) and where the reader hands them on (`quic-recv`),
/// in the gate's `LATMARK <us> <pid> <what>` form, with the lane. A network
/// leg of a warm exec then splits into waiting to write, the wire, and
/// waiting to be handled. Only the exec's own frames (`exec-*`, `l2-close`).
#[cfg(feature = "test-hooks")]
fn quic_mark(what: &str, lane: &str, payload: &[u8]) {
    if std::env::var_os("TUNLION_TEST_LATMARK").is_none() {
        return;
    }
    let Ok(v) = serde_json::from_slice::<Value>(payload) else { return };
    let kind = v["type"].as_str().unwrap_or("");
    // An access-gossip frame too, with its size: what shares the link with a
    // session's bytes while a burst goes round.
    if !(kind.starts_with("exec-") || kind == "l2-close" || kind.starts_with("obj-gossip")) {
        return;
    }
    let us = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros()).unwrap_or(0);
    crate::hooks::mark(&format!("LATMARK {us} {} exec {what} {kind} sid={} lane={lane} len={}", std::process::id(), v["sid"], payload.len()));
}

#[cfg(not(feature = "test-hooks"))]
#[inline]
fn quic_mark(_what: &str, _lane: &str, _payload: &[u8]) {}

/// Test-hooks (`TUNLION_TEST_LATMARK`): marks a keystroke-sized data frame
/// (at most 4 KiB: an echo carries the terminal's redraw) where QUIC takes it and where the reader hands it on,
/// so a keystroke's echo splits into the same parts an exec's frames do.
#[cfg(feature = "test-hooks")]
fn quic_mark_data(what: &str, sid: u32, len: usize) {
    if len > 4096 || std::env::var_os("TUNLION_TEST_LATMARK").is_none() {
        return;
    }
    let us = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros()).unwrap_or(0);
    crate::hooks::mark(&format!("LATMARK {us} {} exec {what} sid={sid} len={len}", std::process::id()));
}

#[cfg(not(feature = "test-hooks"))]
#[inline]
fn quic_mark_data(_what: &str, _sid: u32, _len: usize) {}

const KIND_CONTROL: u8 = 0;
const KIND_DATA: u8 = 1;

use crate::lane::{background_cap, ends_a_stream, follows_its_stream, has_data_lane, lane_of, BackgroundWindow, DataClass, Frame, Lane};


use crate::clock::now_ms;

impl DirectTransport {
    fn primary_datagrams(&self) -> Option<&datagrams::PrimaryDatagrams> {
        self.primary.then(|| {
            self.datagrams
                .get_or_init(|| {
                    datagrams::PrimaryDatagrams::spawn(self.conn.clone(), self.progress.clone(), self.dg.clone())
                })
        })
    }

    /// A control write that waits for the shared send lock instead of failing
    /// with "busy, link kept": the lock holder is itself progress-bounded, so
    /// this waits for capacity and then writes, or reports the transport dead.
    async fn write_control_waiting(&self, lane: Lane, payload: &[u8]) -> Result<()> {
        self.write_framed_inner(lane, KIND_CONTROL, payload, true).await
    }

    /// The lane of a control message (`lane_of`): a message that ends a
    /// stream, or must reach the peer before that end, follows the stream's
    /// data on the lane it went on. The end forgets the stream.
    fn control_lane_of(&self, msg: &Value) -> Lane {
        let msg_type = msg["type"].as_str().unwrap_or("");
        let wrote_on = if follows_its_stream(msg_type) {
            let sid = msg["sid"].as_u64().and_then(|s| u32::try_from(s).ok());
            let mut wrote = self.wrote_on.lock().unwrap_or_else(|e| e.into_inner());
            match sid {
                Some(sid) if ends_a_stream(msg_type) => wrote.remove(&sid),
                Some(sid) => wrote.get(&sid).copied(),
                None => None,
            }
        } else {
            None
        };
        lane_of(Frame::Control { msg_type, wrote_on }, self.lanes)
    }

    /// The lane of a data frame of `class` on stream `sid`, noted for the
    /// message that ends the stream.
    fn data_lane_of(&self, sid: u32, class: DataClass) -> Lane {
        let lane = lane_of(Frame::Data(class), self.lanes);
        if lane != Lane::Control {
            self.wrote_on.lock().unwrap_or_else(|e| e.into_inner()).insert(sid, lane);
        }
        lane
    }

    /// Frame: [1B kind][4B BE len][payload].
    /// Every write on this link is BOUNDED BY PROGRESS, and a write that makes
    /// no progress within the bound closes the connection.
    ///
    /// All writes share one send stream behind `self.send`. A peer that stays
    /// connected but stops reading (its app is wedged, its terminal paused, its
    /// console in selection mode) fills QUIC flow control, and `write_all` then
    /// parks forever WHILE HOLDING THE LOCK: the connection never idles out,
    /// because quinn keeps answering keepalives underneath. Every later write,
    /// including the daemon event loop's own control sends (liveness pongs,
    /// hellos, announcements), then waits on that lock forever, and the whole
    /// daemon stops: no control socket, no signaling, no new pairings. That is
    /// how a detached shell whose client stopped draining froze a production
    /// daemon.
    ///
    /// So each individual stream write that makes no progress within the
    /// budget marks the link dead and CLOSES the QUIC connection, which wakes
    /// the parked holder with an error and releases the lock. The link is
    /// re-established like any other dead link, and a detached shell keeps its
    /// output for a reattach. A slow reader that keeps draining is NOT a stall:
    /// every write that moves bytes restarts the clock (`write_progressing`).
    async fn write_framed_inner(&self, lane: Lane, kind: u8, payload: &[u8], wait_lock: bool) -> Result<()> {
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow!("direct connection closed"));
        }
        let lane_name = lane.name();
        if kind == KIND_CONTROL {
            quic_mark("quic-send-start", lane_name, payload);
        }
        let budget = write_stall_budget(kind);
        let mut hdr = [0u8; 5];
        hdr[0] = kind;
        hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        // --- TRACE ---
        let trace = cfg!(feature = "debug-logs") && std::env::var("TUNLION_TRACE_THROUGHPUT").is_ok();
        let t_lock_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        // The background lane has one writer, paced (`background_sender`).
        if lane == Lane::Background {
            let mut framed = Vec::with_capacity(hdr.len() + payload.len());
            framed.extend_from_slice(&hdr);
            framed.extend_from_slice(payload);
            return self
                .background_sender()
                .send(framed)
                .map_err(|_| anyhow!("direct connection closed"));
        }
        let mut s = if wait_lock {
            self.lane_stream(lane).await?.lock().await
        } else {
            self.lock_send(lane, kind).await?
        };
        let lock_us = t_lock_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow!("direct connection closed"));
        }
        let t_hdr_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        // QUIC streams apply flow control internally; a write parks on the
        // peer's receive window, that IS the backpressure (no manual high-water
        // loop needed). A frozen receiver stalls here, so last_activity stops
        // advancing exactly like the DataChannel path's #28 guard.
        self.write_progressing(&mut s, &hdr, budget, "hdr").await?;
        let hdr_us = t_hdr_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        let t_body_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        self.write_progressing(&mut s, payload, budget, "body").await?;
        let body_us = t_body_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        if trace && lock_us + hdr_us + body_us > 1000 {
            dlog!("[TRACE direct write_framed] lock={}us hdr={}us body={}us payload_len={} kind={}", lock_us, hdr_us, body_us, payload.len(), kind);
        }
        if kind == KIND_CONTROL {
            quic_mark("quic-sent", lane_name, payload);
        }
        Ok(())
    }

    /// Take the shared send lock, waiting at most `send_lock_budget(kind)`.
    ///
    /// A timeout here does NOT mark the link dead. Every holder of this lock is
    /// itself progress-bounded (`write_progressing`), so a holder parked on a
    /// peer that stopped reading kills the link and releases the lock within
    /// one stall budget on its own. A lock that is still held past this bound
    /// therefore means writers ahead of us are MOVING bytes (a slow link with
    /// large frames queued): contention, not a dead peer. Only this caller's
    /// write is refused; the link and the writes ahead of it are kept.
    async fn lock_send(&self, lane: Lane, kind: u8) -> Result<tokio::sync::MutexGuard<'_, SendStream>> {
        let budget = send_lock_budget(kind);
        let lane = self.lane_stream(lane).await?;
        match tokio::time::timeout(budget, lane.lock()).await {
            Ok(guard) => Ok(guard),
            Err(_) => Err(anyhow!(
                "direct send lock still busy after {budget:?}: other writes on this link are still in progress (link kept)"
            )),
        }
    }

    /// The link's congestion window (bytes) and round trip, as QUIC
    /// measures them now.
    fn path_rate(&self) -> (u64, std::time::Duration) {
        #[cfg(test)]
        if let Some(p) = TEST_PATH.with(|c| c.get()) {
            return p;
        }
        let path = self.conn.stats().path;
        (path.cwnd, path.rtt)
    }

    /// The background lane's writer task, started with its first frame: it
    /// writes each queued frame whole, paced (`write_background`), and ends
    /// with the transport or its link.
    fn background_sender(&self) -> &tokio::sync::mpsc::UnboundedSender<Vec<u8>> {
        self.background_queue.get_or_init(|| {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            let me = self.me.clone();
            tokio::spawn(async move {
                while let Some(framed) = rx.recv().await {
                    let Some(t) = me.upgrade() else { break };
                    if t.dead.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    let Ok(lane) = t.lane_stream(Lane::Background).await else { break };
                    let mut s = lane.lock().await;
                    if t.write_background(&mut s, &framed, write_stall_budget(KIND_CONTROL)).await.is_err() {
                        break;
                    }
                    if framed.len() > 5 && framed[0] == KIND_CONTROL {
                        quic_mark("quic-sent", Lane::Background.name(), &framed[5..]);
                    }
                }
            });
            tx
        })
    }

    /// Write `buf` on the background lane at most `lane::background_cap`
    /// bytes per round trip, a piece at a time: a keystroke sent meanwhile
    /// finds at most that much gossip ahead of it on the wire. Each piece is
    /// progress-bounded like every write (`write_progressing`); the wait
    /// between pieces is the link's rate, not a stall.
    async fn write_background(&self, s: &mut SendStream, mut buf: &[u8], budget: std::time::Duration) -> Result<()> {
        while !buf.is_empty() {
            let (cwnd, rtt) = self.path_rate();
            let cap = background_cap(cwnd, rtt);
            let window = rtt.max(std::time::Duration::from_millis(1));
            let now = self.made_at.elapsed();
            let step = self.background.lock().unwrap_or_else(|e| e.into_inner()).take(now, window, cap, buf.len());
            match step {
                Ok(n) => {
                    self.write_progressing(s, &buf[..n], budget, "background").await?;
                    buf = &buf[n..];
                }
                Err(at) => tokio::time::sleep(at.saturating_sub(now)).await,
            }
        }
        Ok(())
    }

    /// A lane's stream: the control stream, or the lane's own, opened on
    /// first use at the lane's priority (`Lane::priority`).
    async fn lane_stream(&self, lane: Lane) -> Result<&Mutex<SendStream>> {
        let cell = match lane {
            Lane::Control => return Ok(&*self.send),
            Lane::Interactive => &self.lane_streams[0],
            Lane::Background => &self.lane_streams[1],
            Lane::Bulk => &self.lane_streams[2],
        };
        cell.get_or_try_init(|| async {
            let s = self.conn.open_uni().await.map_err(|e| anyhow!("direct {} lane: {e}", lane.name()))?;
            s.set_priority(lane.priority()).map_err(|e| anyhow!("direct {} lane priority: {e}", lane.name()))?;
            Ok::<_, anyhow::Error>(Mutex::new(s))
        })
        .await
    }

    /// Write all of `buf`, bounding each individual stream write (not the
    /// total) by `budget`. A write that returns bytes restarts the clock, so a
    /// slow but draining reader never trips it however long the whole buffer
    /// takes; a write that moves nothing for `budget` is a stall
    /// (`write_stalled`). A stream error marks the link dead, as before.
    async fn write_progressing(
        &self,
        s: &mut SendStream,
        buf: &[u8],
        budget: Duration,
        what: &str,
    ) -> Result<()> {
        let mut pos = 0usize;
        while pos < buf.len() {
            match tokio::time::timeout(budget, s.write(&buf[pos..])).await {
                // quinn only returns 0 for an empty buffer, which the loop
                // condition excludes; treat it as an error rather than spin.
                Ok(Ok(0)) => {
                    self.dead.store(true, std::sync::atomic::Ordering::Relaxed);
                    return Err(anyhow!("direct write {what}: the stream accepted no bytes"));
                }
                Ok(Ok(n)) => pos += n,
                Ok(Err(e)) => {
                    self.dead.store(true, std::sync::atomic::Ordering::Relaxed);
                    return Err(anyhow!("direct write {what}: {e}"));
                }
                Err(_) => return Err(self.write_stalled(budget)),
            }
        }
        Ok(())
    }

    /// A write made no progress for `budget`: mark the link dead and CLOSE the
    /// QUIC connection, which wakes whoever is parked on the stream with an
    /// error and releases the lock.
    fn write_stalled(&self, budget: Duration) -> anyhow::Error {
        self.dead.store(true, std::sync::atomic::Ordering::Relaxed);
        self.conn.close(quinn::VarInt::from_u32(0x5741), b"write stalled");
        anyhow!("direct write made no progress for {budget:?}: the peer is not reading, link closed")
    }

    /// The data frame's write: `[hdr][sid][offset][payload]` as four
    /// progress-bounded writes under one hold of the send lock (scatter-gather,
    /// no copy of the payload). Only `send_frame`'s production path calls this.
    async fn write_data_frame(&self, lane: Lane, sid: u32, offset: u64, payload: &[u8]) -> Result<()> {
        let budget = write_stall_budget(KIND_DATA);
        let trace = cfg!(feature = "debug-logs") && std::env::var("TUNLION_TRACE_THROUGHPUT").is_ok();
        let t_total_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        let t_lock_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        quic_mark_data("quic-send-start-data", sid, payload.len());
        let mut s = self.lock_send(lane, KIND_DATA).await?;
        let lock_us = t_lock_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow!("direct connection closed"));
        }
        let mut hdr = [0u8; 5];
        hdr[0] = KIND_DATA;
        let payload_len = (4 + 8 + payload.len()) as u32;
        hdr[1..5].copy_from_slice(&payload_len.to_be_bytes());
        let t_hdr_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        self.write_progressing(&mut s, &hdr, budget, "hdr").await?;
        let hdr_us = t_hdr_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        let t_sid_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        self.write_progressing(&mut s, &sid.to_be_bytes(), budget, "sid").await?;
        let sid_us = t_sid_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        let t_off_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        self.write_progressing(&mut s, &offset.to_be_bytes(), budget, "offset").await?;
        let off_us = t_off_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        let t_body_start = if trace { Some(crate::clock::Instant::now()) } else { None };
        self.write_progressing(&mut s, payload, budget, "body").await?;
        let body_us = t_body_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        drop(s);
        quic_mark_data("quic-sent-data", sid, payload.len());
        let total_us = t_total_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
        if trace {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let c = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if c % 10 == 0 || total_us > 5000 {
                dlog!("[TRACE direct send_frame] sid={} offset={} len={} lock={}us hdr={}us sid={}us off={}us body={}us total={}us", sid, offset, payload.len(), lock_us, hdr_us, sid_us, off_us, body_us, total_us);
            }
        }
        Ok(())
    }
}

impl DirectTransport {
    /// `send_frame` for a data frame of `class` (`lane::DataClass`).
    async fn send_frame_as(&self, class: DataClass, sid: u32, offset: u64, payload: &[u8]) -> Result<()> {
        // P5 (GAP-6): the relay->direct UPGRADE lift. A transport born AFTER the
        // unblock moment is the prober's DIRECT standby, let it carry data so the
        // verify-before-upgrade can confirm + cut over. In FLAKY mode the lift is
        // granted only for the first few KB (it connects + looks alive for a beat),
        // then it re-freezes, exercising the no-flap guard (verify must DISCARD it).
        // These hooks model the DIRECT path: a link relayed through TURN
        // rides none of them.
        #[cfg(feature = "test-hooks")]
        let unblocked = match direct_unblock_after_ms() {
            Some(after) => self.born_ms >= after && !self.relayed.load(std::sync::atomic::Ordering::Relaxed),
            None => false,
        };
        // The hooks decide whether this frame is black-holed, never how a frame
        // is written: a frame that goes out goes out below, through the one
        // write that records the lane it rode (`data_lane_of`). The healed
        // standby's frames used to be written here on their own, the lane went
        // unrecorded, and the file's `file-end` then rode the interactive lane
        // ahead of its last megabytes on the bulk lane: the receiver completed
        // the file short, dropped the tail as chunks for an unknown stream, and
        // every re-request lost its own tail the same way until the re-fetch
        // budget ran out (relay upgrade gate U1 (c), Capability CI run
        // 52166447196: "file missing or corrupt across the upgrade").
        #[cfg(feature = "test-hooks")]
        let healthy_standby = unblocked && !self.frozen.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(feature = "test-hooks")]
        if healthy_standby && direct_flaky_upgrade() {
            // Flaky standby: carry a few KB (so it connects and looks alive for a
            // beat), then re-freeze so the verify window can never confirm.
            let prior = self
                .sent_data
                .fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
            if prior + (payload.len() as u64) >= FLAKY_REFREEZE_BYTES {
                self.frozen.store(true, std::sync::atomic::Ordering::Relaxed);
                eprintln!("[test] FLAKY direct standby re-froze at {prior} bytes, verify must discard it");
                loop {
                    if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(anyhow!("direct connection closed (flaky standby discarded)"));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
        // P0 PROOF hook: black-hole the data path after N bytes on the FIRST
        // transport. We DON'T write and DON'T stamp last_activity, so this
        // transport's idle_ms() climbs while the connection stays up and control
        // frames keep flowing, exactly the stall the bytes-moved watchdog must
        // catch. Parking here (not erroring) mimics a wire that silently drops
        // data: the sender just stops making progress. One-shot via FROZE_ONCE,
        // so the ladder's fresh re-dial (rung c) streams normally and recovers.
        // The freeze models the DIRECT path failing: a link relayed through
        // TURN does not ride it.
        #[cfg(feature = "test-hooks")]
        if let Some(limit) = freeze_after_bytes().filter(|_| !healthy_standby && !self.relayed.load(std::sync::atomic::Ordering::Relaxed)) {
            // Engage the freeze the first time THIS transport crosses the byte
            // threshold AND no transport has frozen yet (one episode per process).
            if !self.frozen.load(std::sync::atomic::Ordering::Relaxed) {
                let prior = self
                    .sent_data
                    .fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
                if freeze_persist() {
                    // Persistent mode (P1 relay-fallback gate): EVERY direct
                    // transport freezes. The FIRST one freezes after `limit` bytes
                    // (so the receiver builds a real .part to resume from); once
                    // that first freeze has happened (FROZE_ONCE latched), every
                    // SUBSEQUENT fresh direct transport, the ladder's rung-c
                    // re-dials, freezes IMMEDIATELY (at byte 0), making zero
                    // progress. So direct can NEVER carry the file forward and the
                    // ladder must exhaust → escalate to relay (rung d). Without the
                    // immediate-freeze, each re-dial would ship another `limit`
                    // bytes, note_progress would reset the episode, and the ladder
                    // would loop on direct forever instead of escalating.
                    let already_froze = FROZE_ONCE.load(std::sync::atomic::Ordering::SeqCst);
                    let cross = prior + (payload.len() as u64) >= limit;
                    if already_froze || cross {
                        FROZE_ONCE.store(true, std::sync::atomic::Ordering::SeqCst);
                        self.frozen.store(true, std::sync::atomic::Ordering::Relaxed);
                        eprintln!("[test] data-path FREEZE engaged at {} bytes, black-holing this transport", prior);
                    }
                } else if prior + (payload.len() as u64) >= limit
                    && !FROZE_ONCE.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    // One-shot (P0): only the FIRST transport freezes; rung-c's
                    // fresh re-dial streams normally and recovers.
                    self.frozen.store(true, std::sync::atomic::Ordering::Relaxed);
                    eprintln!("[test] data-path FREEZE engaged at {} bytes, black-holing this transport", prior);
                }
            }
            // Once dark, EVERY send_frame on this transport parks, the path
            // stays black-holed until the ladder tears it down (rung c).
            if self.frozen.load(std::sync::atomic::Ordering::Relaxed) {
                loop {
                    if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(anyhow!("direct connection closed (frozen path repaired)"));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
        // --- PROD PATH: scatter-gather without intermediate Vec copy ---
        // Previously this was behind a test-hook guard (dead code in prod), causing
        // an extra 1 MiB alloc+memcpy per chunk. Now we write directly.
        //
        // Bounded like every other write on this link (`write_framed_inner`): the
        // lock wait has its own bound (`send_lock_budget`), and each of the
        // four writes must make progress within the data stall budget. A stall
        // closes the connection instead of parking forever while holding the
        // shared send lock (which would block every control send behind it);
        // a slow reader that keeps draining never trips it, however long the
        // whole frame takes.
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow!("direct connection closed"));
        }
        let lane = self.data_lane_of(sid, class);
        self.write_data_frame(lane, sid, offset, payload).await?;
        self.last_activity.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
        // Bug 2 PROOF hook: force structural death mid-transfer after N bytes.
        // One-shot: only the first transport dies; the re-dial (rung c) streams
        // normally and recovers. total crosses the threshold AFTER this frame's
        // bytes have been written, so the receiver has a real partial on disk.
        if let Some(limit) = die_after_bytes() {
            let total = TOTAL_DIRECT_BYTES.fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed) + payload.len() as u64;
            if total >= limit && !DIED_ONCE.swap(true, std::sync::atomic::Ordering::SeqCst) {
                self.dead.store(true, std::sync::atomic::Ordering::Relaxed);
                eprintln!("[test] DIRECT DEATH at {} total bytes (limit={}), transport killed", total, limit);
                return Err(anyhow!("direct connection killed (test hook DIE_AT) after {} bytes", total));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Transport for DirectTransport {
    async fn send_control(&self, msg: &Value) -> Result<()> {
        // A link-wide barrier follows the data of every lane (`barrier_lanes`).
        let barrier = crate::lane::barrier_lanes(msg["type"].as_str().unwrap_or(""), self.lanes);
        if !barrier.is_empty() {
            for lane in barrier {
                let mut copy = msg.clone();
                copy["lane"] = Value::from(lane.name());
                copy["of"] = Value::from(barrier.len());
                self.write_framed_inner(*lane, KIND_CONTROL, copy.to_string().as_bytes(), false).await?;
            }
            return Ok(());
        }
        let text = msg.to_string();
        let lane = self.control_lane_of(msg);
        self.write_framed_inner(lane, KIND_CONTROL, text.as_bytes(), false).await
    }

    async fn send_control_wait(&self, msg: &Value) -> Result<()> {
        let text = msg.to_string();
        let lane = self.control_lane_of(msg);
        self.write_control_waiting(lane, text.as_bytes()).await
    }

    async fn send_frame(&self, sid: u32, offset: u64, payload: &[u8]) -> Result<()> {
        self.send_frame_as(DataClass::Interactive, sid, offset, payload).await
    }

    async fn send_bulk_frame(&self, sid: u32, offset: u64, payload: &[u8]) -> Result<()> {
        self.send_frame_as(DataClass::Bulk, sid, offset, payload).await
    }

    async fn flush(&self) -> Result<()> {
        // Per-file flush (called after every `file-end`). QUIC is ordered and
        // reliable, so file N's buffered tail is delivered before file N+1's
        // bytes with no app-layer action, and we MUST NOT `finish()` here or a
        // multi-file send dies after the first file. The real delivery barrier
        // is in `drain_finish()`, run once at teardown.
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow!("direct connection closed while flushing"));
        }
        Ok(())
    }

    async fn drain_finish(&self) -> Result<()> {
        // THE cross-machine fix. `write_all` only commits bytes to quinn's send
        // buffer; dropping the connection (process exit after `send`) sends
        // CONNECTION_CLOSE immediately and discards anything not yet acked, on a
        // real WAN that truncates the last file's tail (loopback hid it: the
        // buffer drains before close). quinn's documented barrier: `finish()` the
        // stream (this runs ONLY at final teardown, so ending the send half is
        // correct), then await `stopped()`, which resolves `Ok(None)` once the
        // peer has acknowledged receipt of every byte incl. the FIN.
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(()); // connection already gone, nothing left to drain
        }
        // The lock is bounded too: it sat outside the 180 s wall below, so a
        // writer parked on the stream parked the drain with it. Any holder is
        // itself progress-bounded and closes the link when it stalls, so a lock
        // still held past `send_lock_budget` means writes ahead are still
        // moving: give up on this drain, but do not declare the link dead.
        // The lanes drain first: their bytes were written before the control
        // stream's end, and the peer reads every stream until each ends.
        for lane in self.lane_streams.iter().filter_map(|c| c.get()) {
            let stopped = {
                let mut s = tokio::time::timeout(send_lock_budget(KIND_DATA), lane.lock())
                    .await
                    .map_err(|_| anyhow!("direct drain: a lane is still busy"))?;
                let _ = s.finish();
                s.stopped()
            };
            match tokio::time::timeout(std::time::Duration::from_secs(180), stopped).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(anyhow!("direct drain: peer dropped before full ack: {e}")),
                Err(_) => return Err(anyhow!("direct drain: timed out after 180s awaiting peer ack")),
            }
        }
        let stopped = {
            let mut s = tokio::time::timeout(send_lock_budget(KIND_DATA), self.send.lock())
                .await
                .map_err(|_| anyhow!("direct drain: the control stream is still busy"))?;
            let _ = s.finish(); // harmless if already finished/stopped
            s.stopped()
        };
        // A live-but-slow transfer keeps acks flowing, so this waits exactly as
        // long as delivery needs; a dead peer makes quinn error `stopped()`. The
        // outer wall is only a backstop against a silently half-dead peer so we
        // never hang forever (Ctrl-C also escapes).
        match tokio::time::timeout(std::time::Duration::from_secs(180), stopped).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(anyhow!("direct drain: peer dropped before full ack: {e}")),
            Err(_) => Err(anyhow!("direct drain: timed out after 180s awaiting peer ack")),
        }
    }

    fn drain_after_delivery_ack(&self) -> bool {
        // The drain is also how the receiver sees the stream end cleanly.
        true
    }

    fn max_payload(&self) -> usize {
        MAX_DIRECT_PAYLOAD
    }

    // --- L3 data plane (serve_tun): IP packets over QUIC unreliable datagrams ---
    // Datagrams, NOT the reliable streams send_frame uses: tunneling a reliable
    // transport over another reliable one collapses under loss (double retransmit).
    // Datagrams are lossy + unordered, like the UDP WireGuard rides, so the inner
    // flow's own congestion control stays in charge.
    fn supports_datagrams(&self) -> bool {
        self.primary
    }

    fn heartbeat_ready(&self) -> bool {
        self.primary && self.conn.max_datagram_size().is_some()
    }

    fn send_heartbeat(&self, nonce: u64) -> Result<()> {
        if self.is_dead() || self.primary_datagrams().is_none() {
            return Err(anyhow!("no primary heartbeat lane"));
        }
        datagrams::write_heartbeat(&self.conn, crate::heartbeat::Frame::Probe(nonce))?;
        self.dg.tx_heartbeat.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn take_heartbeat_ack(&self) -> Option<crate::heartbeat::HeartbeatAck> {
        self.primary_datagrams()?.take_ack()
    }
    fn note_loop_progress(&self) {
        self.progress.note();
    }
    fn is_dead(&self) -> bool {
        // #312: a PRIMARY link whose peer ended its send half can never receive
        // again, so it is dead for every purpose that matters (health checks,
        // re-establishment) even though our write half technically still works.
        // A WORKER is not: ending a one-shot stream is how workers finish, and
        // its delivery-ack write half is still owed.
        self.dead.load(std::sync::atomic::Ordering::Relaxed)
            || (self.primary && self.rx_ended.load(std::sync::atomic::Ordering::Relaxed))
            // The allocation it rides is gone (a refused refresh or rebind,
            // or the server's port refusing us): nothing will cross again.
            || self.relay_socket.get().is_some_and(|s| s.lost())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn source_id(&self) -> Option<SourceId> {
        Some(self.source)
    }

    fn attempt_id(&self) -> Option<AttemptId> {
        self.attempt
    }
    fn quic_connection(&self) -> Option<quinn::Connection> {
        // Cloning a quinn::Connection is a handle clone, not a new connection.
        Some(self.conn.clone())
    }
    fn force_close(&self) {
        self.dead.store(true, std::sync::atomic::Ordering::Relaxed);
        self.conn.close(0u32.into(), b"dropped");
    }

    async fn open_stream(&self) -> Option<(quinn::SendStream, quinn::RecvStream, quinn::Connection)> {
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        match self.conn.open_bi().await {
            Ok(s) => Some((s.0, s.1, self.conn.clone())),
            Err(_) => None,
        }
    }

    fn send_datagram(&self, packet: &[u8]) -> Result<()> {
        if self.dead.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow!("direct connection closed"));
        }
        let r = self.conn.send_datagram(bytes::Bytes::copy_from_slice(packet));
        self.dg.note_send(&r);
        r.map_err(|e| anyhow!("send_datagram: {e}"))
    }

    fn datagram_report(&self) -> Option<serde_json::Value> {
        Some(self.dg.report(&self.conn))
    }

    async fn recv_datagram(&self) -> Result<bytes::Bytes> {
        self.primary_datagrams()
            .ok_or_else(|| anyhow!("only a primary stream owns the datagram receive lane"))?
            .recv_ip()
            .await
    }

    async fn recv_datagrams(&self, out: &mut Vec<bytes::Bytes>, max: usize) -> Result<()> {
        self.primary_datagrams()
            .ok_or_else(|| anyhow!("only a primary stream owns the datagram receive lane"))?
            .recv_ip_batch(out, max)
            .await
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    fn channel_binding(&self) -> Option<Vec<u8>> {
        // The same RFC-5705 exporter the pair-secret auth binds to; a relay that
        // terminates TLS on each leg derives a DIFFERENT value, so an announce
        // signed against it cannot be forwarded/replayed across the relay.
        keying_material(&self.conn).ok().map(|km| km.to_vec())
    }

    fn sid_answerer(&self) -> bool {
        self.answerer
    }

    fn data_received_at_ms(&self) -> Option<u64> {
        Some(self.data_heard.load(std::sync::atomic::Ordering::Relaxed)).filter(|at| *at > 0)
    }

    fn idle_ms(&self) -> u64 {
        if self.is_dead() {
            return u64::MAX;
        }
        let _ = &self.conn; // keep the connection alive for the link's lifetime
        now_ms().saturating_sub(self.last_activity.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn is_alive(&self) -> bool {
        // TWO QUESTIONS, NOT ONE FACT: `is_dead()` asks "can this link ever receive again" and
        // `is_alive()` asks "is this connection usable". They differ on exactly one case -- a
        // PRIMARY whose peer ended its send half -- and that case is a half-closed connection
        // whose write half still works. Answering the strict question here made 22 callers treat
        // a healthy half-closed primary as a corpse: warm-link reuse refused it, the daemon's
        // link list and WARM_RELAY_STALE saw it dead, membership and recv_cmd's filters dropped
        // it, and the write-race gate's liveness sweep stopped advancing (its vacuity detector
        // fired, correctly, because the gate had become vacuous). A caller that needs the strict
        // question asks `is_dead()` itself; see `exec_send.rs`'s select arms.
        //
        // Our own teardown flag, OR quinn having closed the connection (idle timeout from the
        // keepalive probe, peer close, transport error). With the 15s keepalive + 30s idle
        // timeout, a NAT-dead or departed peer flips this within ~30s, so warm-link reuse skips it
        // and falls back.
        !self.dead.load(std::sync::atomic::Ordering::Relaxed)
            && self.conn.close_reason().is_none()
    }

    fn path_life(&self) -> Option<crate::net::PathLife> {
        // The loss is read from the connection itself, the same fact
        // `is_alive` reads, not only from the reader task's stamp: the loop
        // saw a closed connection, ended the link and asked how it ended
        // before the reader had run (direct-flap F1 on f89821ccd: the second
        // early death closed 2 ms ahead of the reader's "idle-timed out", was
        // read as a chosen end, and struck nothing).
        if let Some(reason) = self.conn.close_reason() {
            record_path_end(&self.lost_at_ms, &reason);
        }
        let lost_at = self.lost_at_ms.load(std::sync::atomic::Ordering::Relaxed);
        Some(path_life_at(self.born_ms, lost_at, now_ms()))
    }

    fn relayed(&self) -> bool {
        self.relayed.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn relay_allocation(&self) -> Option<std::net::SocketAddr> {
        self.relay_socket.get().map(|s| s.relayed())
    }

    fn check_path(&self) {
        if let Some(s) = self.relay_socket.get().cloned() {
            tokio::spawn(async move {
                if let Err(e) = s.check().await {
                    crate::hooks::debug(&format!("tunlion: relay allocation {} gone: {e}", s.relayed()));
                }
            });
        }
    }

    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        // The actual UDP 5-tuple this direct link is pinned to (post hole-punch
        // this is the punched peer address, like what `tailscale ping` prints).
        // Canonical: a dual-stack endpoint (the lan listener) sees IPv4 peers
        // as `::ffff:a.b.c.d`, which would read as an IPv6 path.
        let a = self.conn.remote_address();
        Some(std::net::SocketAddr::new(a.ip().to_canonical(), a.port()))
    }

    fn rtt_ms(&self) -> Option<u64> {
        // quinn's smoothed RTT estimate, measured continuously from ACKs (kept
        // fresh by the 7s keepalive) - no peer cooperation or round-trip needed.
        Some(self.conn.rtt().as_millis() as u64)
    }

    fn local_ip(&self) -> Option<std::net::IpAddr> {
        // The local address quinn's socket actually sends from for this link.
        // Maps to the outbound interface (tailscale0 / eth0 / docker0) so ping
        // can name the path's local end without guessing.
        self.conn.local_ip()
    }
}

/// Spawn the read loop that demuxes the authenticated stream back into
/// `Ev::Control` / `Ev::Chunk`, attributed to `peer_id` (same as the
/// DataChannel read loop). Mirrors net.rs::wire_channel's reader.
/// #312 P2: every reader exit is reported at a RELEASE-VISIBLE level for a
/// primary link, so a link that goes deaf can never be silent again. The old
/// diagnostics here were `#[cfg(debug_assertions)]` -- compiled out of exactly
/// the release builds the gates run, which is why a one-way link cost a day of
/// instrumentation to find. Workers stay at debug: a one-shot worker ending is
/// routine, and saying so on every transfer would be noise.
/// The connection ended because one side CLOSED it on purpose: we did
/// (`LocallyClosed`, e.g. a one-shot finishing) or the peer did
/// (`ApplicationClosed`). Not a failure, so it is never printed as one.
/// Did the network lose the path, as against a close either end chose? The
/// rule the reader applies to its read errors, for `path_life`: an idle
/// timeout, a reset, a
/// transport error or any other connection loss is; our own close and the
/// peer's application close are not, except the test path drop, which both
/// ends read as the loss it stands for. Pure.
fn close_is_path_loss(e: &quinn::ConnectionError) -> bool {
    match e {
        quinn::ConnectionError::LocallyClosed => false,
        quinn::ConnectionError::ApplicationClosed(c) => is_test_path_drop_code(c.error_code),
        _ => true,
    }
}

#[cfg(feature = "test-hooks")]
fn is_test_path_drop_code(code: quinn::VarInt) -> bool {
    code == quinn::VarInt::from_u32(TEST_PATH_DROP_CODE)
}

#[cfg(not(feature = "test-hooks"))]
fn is_test_path_drop_code(_code: quinn::VarInt) -> bool {
    false
}

/// The one record of how a link's path ended: the first reason any reader
/// of the connection saw (the endpoint's watcher, the stream reader,
/// `path_life`), stamped once when it was a loss. Later readers may see
/// LocallyClosed, written by our own teardown; the stamp keeps the first.
fn record_path_end(lost_at_ms: &std::sync::atomic::AtomicU64, reason: &quinn::ConnectionError) {
    if close_is_path_loss(reason) {
        let _ = lost_at_ms.compare_exchange(
            0,
            now_ms().max(1),
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// A path's life from its birth, its loss stamp (0: not lost) and now. Pure.
fn path_life_at(born_ms: u64, lost_at_ms: u64, now_ms: u64) -> crate::net::PathLife {
    let end = if lost_at_ms == 0 { now_ms } else { lost_at_ms };
    crate::net::PathLife { lived_ms: end.saturating_sub(born_ms), lost: lost_at_ms != 0 }
}

fn is_clean_close(e: &quinn::ReadExactError) -> bool {
    matches!(
        e,
        quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(
            quinn::ConnectionError::LocallyClosed | quinn::ConnectionError::ApplicationClosed(_)
        ))
    )
}

/// The link went silent and QUIC's idle timer closed it. A one-shot CLI peer
/// (`exec`, `send`, `shell -- cmd`) that exits without a QUIC close leaves
/// exactly this behind on the long-lived side: investigated and harmless, the
/// liveness logic already treats the link as dead and repairs or drops it. It
/// is not an alarm, so it is not printed as one.
fn is_idle_timeout(e: &quinn::ReadExactError) -> bool {
    matches!(
        e,
        quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(
            quinn::ConnectionError::TimedOut
        ))
    )
}

fn note_reader_exit(peer_id: &str, primary: bool, reason: &str, frames: u64, dead: bool) {
    let line = format!(
        "l2: link reader exited peer={peer_id} primary={primary} reason={reason} frames={frames} dead={dead}"
    );
    if primary {
        crate::hooks::say(&line);
    } else {
        crate::hooks::debug(&line);
    }
}

/// The link's read loop, as a future that does nothing until it is spawned.
/// `make_transport` spawns it at once; `make_transport_unread` hands it back so
/// the caller can announce the link first (see `UnreadTransport`).
#[allow(clippy::too_many_arguments)]
fn reader_task(
    peer_id: String,
    source: SourceId,
    mut recv: RecvStream,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    last_activity: Arc<std::sync::atomic::AtomicU64>,
    data_heard: Arc<std::sync::atomic::AtomicU64>,
    dead: Arc<std::sync::atomic::AtomicBool>,
    answerer: bool,
    rx_ended: Arc<std::sync::atomic::AtomicBool>,
    primary: bool,
    lost_at_ms: Arc<std::sync::atomic::AtomicU64>,
    hold_data_ms: u64,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    // The network lost the path: stamp when, once. `max(1)` keeps a loss in
    // the first millisecond of process uptime distinct from "not lost".
    let note_lost = move || {
        let _ = lost_at_ms.compare_exchange(
            0,
            now_ms().max(1),
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        );
    };
    async move {
        let mut frames: u64 = 0;
        let trace = cfg!(feature = "debug-logs") && std::env::var("TUNLION_TRACE_THROUGHPUT").is_ok();
        let mut last_chunk_time = if trace { Some(crate::clock::Instant::now()) } else { None };
        let mut chunk_counter: u64 = 0;
        loop {
            let t_hdr_start = if trace { Some(crate::clock::Instant::now()) } else { None };
            let mut hdr = [0u8; 5];
            if let Err(e) = recv.read_exact(&mut hdr).await {
                // FinishedEarly is the peer cleanly ending their send half
                // (e.g. after the final file chunk). Our WRITE half is still
                // open for delivery-ack — DO NOT mark the transport as dead.
                if matches!(&e, quinn::ReadExactError::FinishedEarly(_)) {
                    // #312: record it, but let `is_dead()` decide what it means
                    // for THIS transport (fatal for a primary, normal for a
                    // worker). `dead` stays false exactly as the comment above
                    // requires.
                    rx_ended.store(true, std::sync::atomic::Ordering::Relaxed);
                    // At a frame boundary this is the peer ending its send half
                    // on purpose (a one-shot finishing): the normal end, so it
                    // is debug-level like the clean-close arm below. It printed
                    // after every successful exec/send at normal verbosity. The
                    // liveness consequence is unchanged (`rx_ended`, decided by
                    // `is_dead()`); a FIN mid-frame (`body`) stays loud.
                    crate::hooks::debug(&format!(
                        "l2: link reader exited peer={peer_id} primary={primary} reason=finished-early(hdr) frames={frames} dead=false"
                    ));
                    break;
                }
                // A connection WE closed (a one-shot `exec` finishing) or one the
                // peer closed cleanly is the normal end of a link. It is still
                // dead -- the liveness logic must know -- but it is not an alarm.
                // It used to print `[DEAD] spawn_reader ... LocallyClosed` plus
                // `l2: link reader exited ... dead=true` after every SUCCESSFUL
                // exec, which a first-time-user test read as a crash.
                #[cfg(feature = "test-hooks")]
                if is_test_path_drop(&e) {
                    test_hold_loss_stamp().await;
                    note_lost();
                    dead.store(true, std::sync::atomic::Ordering::Relaxed);
                    crate::hooks::debug(&format!(
                        "l2: link idle-timed out peer={peer_id} primary={primary} answerer={answerer} frames={frames} (test path drop)"
                    ));
                    break;
                }
                if is_clean_close(&e) {
                    dead.store(true, std::sync::atomic::Ordering::Relaxed);
                    crate::hooks::debug(&format!(
                        "l2: link closed cleanly peer={peer_id} primary={primary} frames={frames} ({e}: {e:?})"
                    ));
                    break;
                }
                if is_idle_timeout(&e) {
                    test_hold_loss_stamp().await;
                    note_lost();
                    dead.store(true, std::sync::atomic::Ordering::Relaxed);
                    crate::hooks::debug(&format!(
                        "l2: link idle-timed out peer={peer_id} primary={primary} answerer={answerer} frames={frames} ({e})"
                    ));
                    break;
                }
                crate::hooks::debug(&format!("[DEAD] spawn_reader: peer={} answerer={answerer} read hdr error: {e:?}", peer_id));
                test_hold_loss_stamp().await;
                note_lost();
                dead.store(true, std::sync::atomic::Ordering::Relaxed);
                note_reader_exit(&peer_id, primary, "read-error(hdr)", frames, true);
                break;
            }
            let kind = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if kind == KIND_CONTROL && len > crate::control_limits::MAX_CONTROL_BYTES {
                dead.store(true, std::sync::atomic::Ordering::Relaxed);
                note_reader_exit(&peer_id, primary, "control-metadata-too-large", frames, true);
                break;
            }
            // Guard against an absurd length (a corrupt/hostile peer); cap well
            // above MAX_DIRECT_PAYLOAD + the 4-byte sid.
            if len > MAX_DIRECT_PAYLOAD + 64 {
                crate::hooks::debug(&format!("[DEAD] spawn_reader: peer={} absurd len={}", peer_id, len));
                dead.store(true, std::sync::atomic::Ordering::Relaxed);
                note_reader_exit(&peer_id, primary, "absurd-length", frames, true);
                break;
            }
            let hdr_us = t_hdr_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
            let t_body_start = if trace { Some(crate::clock::Instant::now()) } else { None };
            let mut body = vec![0u8; len];
            if let Err(e) = recv.read_exact(&mut body).await {
                // FinishedEarly after a header means clean end-of-stream after
                // the sender's final frame — not a protocol error.
                if matches!(&e, quinn::ReadExactError::FinishedEarly(_)) {
                    rx_ended.store(true, std::sync::atomic::Ordering::Relaxed);
                    note_reader_exit(&peer_id, primary, "finished-early(body)", frames, false);
                    break;
                }
                if is_clean_close(&e) {
                    dead.store(true, std::sync::atomic::Ordering::Relaxed);
                    crate::hooks::debug(&format!(
                        "l2: link closed cleanly mid-frame peer={peer_id} primary={primary} frames={frames} ({e})"
                    ));
                    break;
                }
                crate::hooks::debug(&format!("[DEAD] spawn_reader: peer={} read body error kind={} err={e:?}", peer_id, kind));
                test_hold_loss_stamp().await;
                note_lost();
                dead.store(true, std::sync::atomic::Ordering::Relaxed);
                note_reader_exit(&peer_id, primary, "read-error(body)", frames, true);
                break;
            }
            let body_us = t_body_start.map(|t| t.elapsed().as_micros()).unwrap_or(0);
            frames += 1;
            match kind {
                KIND_CONTROL => {
                    quic_mark("quic-recv", "-", &body);
                    match crate::control_limits::decode_control(&body) {
                        Some(v) => {
                            let _ = tx.send(crate::net::Ev::Sourced {
                                pid: peer_id.clone(),
                                source,
                                inner: Box::new(crate::net::Ev::Control(peer_id.clone(), v)),
                            });
                        }
                        // A control frame we cannot parse used to vanish here with
                        // no trace; it is a frame the peer believes it sent.
                        None => crate::hooks::debug(&format!(
                            "l2: control frame dropped (invalid or over metadata limits) peer={peer_id} frames={frames}"
                        )),
                    }
                }
                KIND_DATA => {
                    // Frame: [4B sid][8B abs_offset][payload]
                    if body.len() >= 12 {
                        if hold_data_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(hold_data_ms)).await;
                        }
                        last_activity.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
                        data_heard.store(now_ms().max(1), std::sync::atomic::Ordering::Relaxed);
                        let sid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                        quic_mark_data("quic-recv-data", sid, body.len() - 12);
                        let offset = u64::from_be_bytes([
                            body[4], body[5], body[6], body[7],
                            body[8], body[9], body[10], body[11],
                        ]);
                        // --- TRACE ---
                        if trace {
                            chunk_counter += 1;
                            let now = crate::clock::Instant::now();
                            let since_last = last_chunk_time.map(|t| now.duration_since(t).as_micros()).unwrap_or(0);
                            last_chunk_time = Some(now);
                            if chunk_counter % 10 == 0 || since_last > 5000 {
                                dlog!("[TRACE direct recv] chunk={} hdr_read={}us body_read={}us since_last_chunk={}us len={} sid={} offset={}", chunk_counter, hdr_us, body_us, since_last, len, sid, offset);
                            }
                        }
                        // Zero-copy: convert Vec directly to Bytes, then split off the 12-byte prefix.
                        let bytes = bytes::Bytes::from(body);
                        let _ = tx.send(crate::net::Ev::Sourced {
                            pid: peer_id.clone(),
                            source,
                            inner: Box::new(crate::net::Ev::Chunk(
                                peer_id.clone(), sid, Some(offset), bytes.slice(12..),
                            )),
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

/// An authenticated direct link whose read loop has NOT started yet.
///
/// The primary link is announced to the event loop with `Ev::DirectReady` (or
/// `DirectUpgradeReady`), and the consumer attaches the transport to its link
/// while handling that event. Its reader feeds the same FIFO. When the reader
/// started inside `make_transport`, a frame the peer sent the moment ITS side
/// was up could be queued as `Ev::Control` before the caller had sent
/// DirectReady, and the consumer then handled it for a link that had no
/// transport yet: `transport_of(pid)` was None and the handler returned
/// without a word. The same ordering hung `tunlion join` on the WebRTC path
/// (net.rs `announce_then_read`).
///
/// `announce` sends the ready event and THEN starts reading, so every frame is
/// queued after it. Unread frames wait in the QUIC stream, so nothing is lost.
/// Dropping this without announcing still starts the reader (a link that never
/// reads would be a silent hang of its own), it just announces nothing.
pub struct UnreadTransport {
    transport: Arc<dyn Transport>,
    reader: std::sync::Mutex<Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>>>,
}

impl UnreadTransport {
    /// Wrap an in-memory transport produced by a `DirectBackend` sim race.
    #[cfg(feature = "sim")]
    pub fn from_sim(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            reader: std::sync::Mutex::new(None),
        }
    }

    /// Wrap an in-memory transport along with a reader future spawned on `announce`.
    #[cfg(feature = "sim")]
    pub fn from_sim_with_reader(
        transport: Arc<dyn Transport>,
        reader: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            transport,
            reader: std::sync::Mutex::new(Some(Box::pin(reader))),
        }
    }

    /// The transport, for callers that must inspect it before announcing.
    /// Mark a link the race made over a TURN allocation as relayed
    /// (`Transport::relayed`).
    /// The link rides this allocation of ours: it is dead once the
    /// allocation is lost, and moves when the allocation rotates
    /// (`Transport::relay_allocation`).
    pub fn ride_allocation(&self, socket: Arc<crate::relay::socket::RelaySocket>) {
        if let Some(d) = self.transport.as_any().downcast_ref::<DirectTransport>() {
            let _ = d.relay_socket.set(socket);
        }
    }

    pub fn mark_relayed(&self) {
        if let Some(d) = self.transport.as_any().downcast_ref::<DirectTransport>() {
            d.relayed.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn transport(&self) -> &Arc<dyn Transport> {
        &self.transport
    }

    /// Queue `ready(transport)` on `tx`, then start the read loop.
    pub fn announce(
        mut self,
        tx: &tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
        ready: impl FnOnce(Arc<dyn Transport>) -> crate::net::Ev,
    ) {
        let _ = tx.send(ready(self.transport.clone()));
        if let Some(reader) = self.take_reader() {
            tokio::spawn(reader);
        }
    }

    fn take_reader(
        &mut self,
    ) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>> {
        self.reader
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

impl Drop for UnreadTransport {
    fn drop(&mut self) {
        if let Some(reader) = self.take_reader() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(reader);
            }
        }
    }
}

/// Authorize the whole worker set before any of its readers can emit events.
pub fn announce_workers(
    mut workers: Vec<UnreadTransport>,
    tx: &tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    pid: String,
    primary_source: SourceId,
) {
    if workers.is_empty() {
        return;
    }
    let transports = workers.iter().map(|w| w.transport.clone()).collect();
    let _ = tx.send(crate::net::Ev::DirectWorkersReady(pid, transports, primary_source));
    for worker in &mut workers {
        if let Some(reader) = worker.take_reader() {
            tokio::spawn(reader);
        }
    }
}

/// Build a `DirectTransport` from an authenticated connection + its auth stream
/// (reused as the control/data stream), wiring the reader into `tx` and
/// starting it at once. Production primary and worker readers use
/// `make_transport_unread` so their readiness is queued first.
#[allow(clippy::too_many_arguments)]
pub fn make_transport(
    peer_id: String,
    conn: quinn::Connection,
    send: SendStream,
    recv: RecvStream,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    answerer: bool,
    ep: Option<quinn::Endpoint>,
    primary: bool,
    attempt: Option<AttemptId>,
) -> Arc<dyn Transport> {
    let mut unread = make_transport_unread(peer_id, conn, send, recv, tx, answerer, ep, primary, attempt);
    if let Some(reader) = unread.take_reader() {
        tokio::spawn(reader);
    }
    unread.transport.clone()
}

/// `make_transport` without starting the reader: see `UnreadTransport`.
#[allow(clippy::too_many_arguments)]
pub fn make_transport_unread(
    peer_id: String,
    conn: quinn::Connection,
    send: SendStream,
    recv: RecvStream,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    answerer: bool,
    ep: Option<quinn::Endpoint>,
    primary: bool,
    attempt: Option<AttemptId>,
) -> UnreadTransport {
    let lost_at_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    make_transport_unread_with(peer_id, conn, send, recv, tx, answerer, ep, primary, attempt, lost_at_ms)
}

/// [`make_transport_unread`] with the link's path-end record supplied: the
/// one its endpoint's watcher writes ([`keep_endpoint_alive`]).
#[allow(clippy::too_many_arguments)]
fn make_transport_unread_with(
    peer_id: String,
    conn: quinn::Connection,
    send: SendStream,
    recv: RecvStream,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    answerer: bool,
    ep: Option<quinn::Endpoint>,
    primary: bool,
    attempt: Option<AttemptId>,
    lost_at_ms: Arc<std::sync::atomic::AtomicU64>,
) -> UnreadTransport {
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(now_ms()));
    let data_heard = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rx_ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let born_ms = now_ms();
    let source = SourceId::next();
    let lanes = has_data_lane(primary);
    #[cfg(feature = "test-hooks")]
    if primary {
        arm_test_path_drop(&conn, born_ms, &lost_at_ms);
    }
    let control_reader = reader_task(
        peer_id.clone(),
        source,
        recv,
        tx.clone(),
        last_activity.clone(),
        data_heard.clone(),
        dead.clone(),
        answerer,
        rx_ended.clone(),
        primary,
        lost_at_ms.clone(),
        0,
    );
    // The peer's lanes (`lane::lane_of`), on a link with them (`lanes`):
    // every stream the peer opens is read, each by a reader of its own, as it
    // arrives. A lane's end says nothing of the link: the control stream's
    // reader owns liveness.
    let bulk_reader = {
        let conn = conn.clone();
        let last_activity = last_activity.clone();
        let data_heard = data_heard.clone();
        let lost_at_ms = lost_at_ms.clone();
        async move {
            if !lanes {
                return;
            }
            // Polled here, beside the accept, not spawned: the lanes' readers
            // live and end with the link's reader like the control stream's.
            use futures_util::StreamExt as _;
            let mut readers = futures_util::stream::FuturesUnordered::new();
            let mut accepting = true;
            loop {
                tokio::select! {
                    got = conn.accept_uni(), if accepting => match got {
                        Ok(recv) => readers.push(reader_task(
                            peer_id.clone(),
                            source,
                            recv,
                            tx.clone(),
                            last_activity.clone(),
                            data_heard.clone(),
                            Arc::default(),
                            answerer,
                            Arc::default(),
                            false,
                            lost_at_ms.clone(),
                            data_lane_delay_ms(),
                        )),
                        Err(_) => accepting = false,
                    },
                    Some(()) = readers.next(), if !readers.is_empty() => {}
                    else => break,
                }
            }
        }
    };
    let reader = async move {
        tokio::join!(control_reader, bulk_reader);
    };
    let transport: Arc<dyn Transport> = Arc::new_cyclic(|me| DirectTransport {
        conn,
        relayed: std::sync::atomic::AtomicBool::new(false),
        relay_socket: std::sync::OnceLock::new(),
        datagrams: std::sync::OnceLock::new(),
        dg: Arc::default(),
        progress: crate::heartbeat::LoopProgress::default(),
        send: Arc::new(Mutex::new(send)),
        lane_streams: Default::default(),
        wrote_on: Default::default(),
        background: Default::default(),
        made_at: crate::clock::Instant::now(),
        background_queue: std::sync::OnceLock::new(),
        me: me.clone(),
        lanes,
        source,
        attempt,
        last_activity,
        data_heard,
        dead,
        rx_ended,
        primary,
        answerer,
        ep,
        #[cfg(feature = "test-hooks")]
        sent_data: std::sync::atomic::AtomicU64::new(0),
        #[cfg(feature = "test-hooks")]
        frozen: std::sync::atomic::AtomicBool::new(false),
        born_ms,
        lost_at_ms,
    });
    let reader: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> =
        Box::pin(reader);
    UnreadTransport { transport, reader: std::sync::Mutex::new(Some(reader)) }
}


/// Mesh reuse: spawn a background task that accepts new incoming QUIC streams
/// on an existing connection. Each accepted stream gets wrapped as a transport
/// and sent as a worker via Ev::DirectWorkersReady — avoiding the 1-RTT
/// handshake for file transfers that re-use the L3 mesh connection.
pub fn spawn_mesh_accept(
    pid: String,
    t: &std::sync::Arc<dyn crate::net::Transport>,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
) {
    if let Some(dt) = t.as_any().downcast_ref::<DirectTransport>() {
        let conn = dt.conn.clone();
        let primary_source = dt.source;
        tokio::spawn(async move {
            loop {
                match conn.accept_bi().await {
                    Ok((send, recv)) => {
                        let conn2 = conn.clone();
                        let worker = make_transport_unread(pid.clone(), conn2, send, recv, tx.clone(), true, None, false, None);
                        announce_workers(vec![worker], &tx, pid.clone(), primary_source);
                    }
                    Err(_) => return,
                }
            }
        });
    }
}

// ========================================================== multi-stream workers ==

/// Dial one direct-QUIC worker connection per port in `ports`.  Each connection
/// gets its OWN endpoint (own UDP socket, own QUIC driver task), letting packet
/// I/O parallelise across cores.  Returns however many completed within the
/// 5-second budget (may be fewer; the caller gracefully degrades).
/// Called by the non-answerer side after receiving the `worker-ports` message.
pub async fn dial_workers(
    ports: Vec<u16>,
    peer_ip: IpAddr,
    tkey: [u8; 32],
    peer_id: String,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    count: usize,
) -> Vec<UnreadTransport> {
    const WORKER_BUDGET: Duration = Duration::from_secs(5);
    if count == 0 || ports.is_empty() {
        return vec![];
    }
    let mut workers = Vec::with_capacity(count.min(ports.len()));
    let deadline = tokio::time::sleep(WORKER_BUDGET);
    tokio::pin!(deadline);

    use futures_util::stream::StreamExt;
    let mut futs: futures_util::stream::FuturesUnordered<_> = ports
        .into_iter()
        .map(|port| {
            let tkey = tkey;
            Box::pin(async move {
                let (ep, _) = bind_endpoint()?;
                let peer = SocketAddr::new(peer_ip, port);
                let connecting =
                    ep.connect(peer, "filament-direct").context("worker connect")?;
                let conn = connecting.await.map_err(|e| handshake_error(e, "worker dial handshake"))?;
                let (s, r) = authenticate(&conn, &tkey, true).await?;
                // Pass the endpoint to make_transport so its lifetime is
                // bound to the DirectTransport (no detached keepalive task).
                Ok::<_, anyhow::Error>((conn, s, r, ep))
            })
        })
        .collect();

    loop {
        tokio::select! {
            result = futs.next() => {
                match result {
                    Some(Ok((conn, send, recv, ep))) => {
                        workers.push(make_transport_unread(
                            peer_id.clone(), conn, send, recv, tx.clone(), false, Some(ep), false, None,
                        ));
                        if workers.len() >= count { break; }
                    }
                    Some(Err(e)) => {
                        crate::hooks::debug(&format!("worker dial: {e}"));
                    }
                    None => break,
                }
            }
            _ = &mut deadline => break,
        }
    }
    workers
}

/// Accept `count` additional direct-QUIC worker connections, one per endpoint,
/// and authenticate each as an acceptor.  Returns however many arrived within
/// the 5-second budget.  Each endpoint in `endpoints` has its own UDP socket,
/// letting the QUIC driver tasks parallelise across cores.
/// Called by the answerer side after the primary transport wins its race.
pub async fn accept_workers(
    endpoints: Vec<Endpoint>,
    tkey: [u8; 32],
    peer_id: String,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    count: usize,
) -> Vec<UnreadTransport> {
    const WORKER_BUDGET: Duration = Duration::from_secs(5);
    if count == 0 || endpoints.is_empty() {
        return vec![];
    }
    let mut workers = Vec::with_capacity(count.min(endpoints.len()));
    let deadline = tokio::time::sleep(WORKER_BUDGET);
    tokio::pin!(deadline);

    use futures_util::stream::StreamExt;
    let mut futs: futures_util::stream::FuturesUnordered<_> = endpoints
        .into_iter()
        .map(|ep| {
            let tkey = tkey;
            Box::pin(async move {
                match ep.accept().await {
                    Some(incoming) => {
                        let conn = incoming.await.map_err(|e| handshake_error(e, "worker accept handshake"))?;
                        let (s, r) = authenticate(&conn, &tkey, false).await?;
                        // Pass the endpoint to make_transport so its lifetime
                        // is bound to the DirectTransport.
                        Ok::<_, anyhow::Error>((conn, s, r, ep))
                    }
                    None => bail!("worker endpoint closed before connection arrived"),
                }
            })
        })
        .collect();

    loop {
        tokio::select! {
            result = futs.next() => {
                match result {
                    Some(Ok((conn, send, recv, ep))) => {
                        workers.push(make_transport_unread(
                            peer_id.clone(), conn, send, recv, tx.clone(), true, Some(ep), false, None,
                        ));
                        if workers.len() >= count { break; }
                    }
                    Some(Err(e)) => {
                        crate::hooks::debug(&format!("worker accept: {e}"));
                    }
                    None => break,
                }
            }
            _ = &mut deadline => break,
        }
    }
    workers
}

// ============================================================== orchestrator ==

fn answerer_for(my_uid: &str, peer_uid: &str, my_id: &str, peer_id: &str) -> Result<bool> {
    crate::net::ensure_ascii_session_id(my_id)?;
    crate::net::ensure_ascii_session_id(peer_id)?;
    crate::net::polite_role(my_uid, peer_uid, my_id, peer_id)
}

fn preferred_connection(is_dialer: bool, answerer: bool) -> bool {
    is_dialer == !answerer
}

/// How long the race waits for the preferred direction once a non-preferred
/// connection authenticated over a path with this `rtt`. The two ends finish
/// authenticating the same connection about a round trip apart, more with a
/// retransmit, and they must pick the SAME connection: one that took the
/// fallback while the other took the preferred one dropped the connection the
/// other end chose, and both saw "connection lost" with zero frames right
/// after DIRECT-CONNECT ok (finding 83e2d5588e, 800 ms RTT). So the grace is
/// a quarter of the budget, or four round trips when that is longer. The
/// caller's `DIRECT_BUDGET` still bounds the whole race. Pure.
fn preferred_grace(rtt: std::time::Duration) -> std::time::Duration {
    (DIRECT_BUDGET / 4).max(rtt * 4)
}

/// The kind of path a connection in the race runs over, best first: rung 1's
/// candidates from the shared endpoint; a hole-punched socket (rung 2, a
/// direct path too); a TURN relay, in either shape (design 4.1, 4.4, 8.10).
/// A direct path ranks above a relayed one, as it does for links
/// (peerloop's `path_rank`; its guard test ties the two orders).
///
/// The two relay shapes are one class, ranked by direction only: each end
/// dials one relay connection (`relay::leg::race_legs`), so there is at most
/// one per direction, which is what makes the winner unique. Ranking the half
/// relay above relay to relay asked the accepting end to tell the shapes
/// apart by the source address, which it cannot do before the peer's
/// candidate arrives, and the two ends then ranked one connection
/// differently and took different ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RacePath {
    Direct = 0,
    Punched = 1,
    Relay = 2,
}

impl RacePath {
    pub fn relayed(self) -> bool {
        matches!(self, RacePath::Relay)
    }
}

/// THE rank of a connection in the race, 0 best: the path first, then the
/// preferred direction (`preferred_connection`). Both ends compute the same
/// rank for the same connection, which is what lets them take the same one.
/// Pure.
pub fn race_rank(path: RacePath, preferred_direction: bool) -> u8 {
    (path as u8) * 2 + u8::from(!preferred_direction)
}

/// The least the race holds a relayed connection for a direct one before it
/// takes the relayed one (4 RTT of the relayed connection when that is
/// longer). A direct handshake that completed by then is waited for in any
/// case (`pick_preferred`'s `best_answered`), so the grace only decides a
/// direct path whose first flight was lost and is not resent yet: quinn's
/// first PTO is about 1 s (333 ms initial RTT estimate), so any grace under
/// that hands such a pair to the relay, and only about 1 s covers one lost
/// flight. It was 1 s; since a relayed link upgrades itself to direct, make
/// before break with no cut, about 6 s later (step 3b), the cheaper side of
/// the trade is the relay: a model of the race (both ends dial, three flights
/// each, quinn's PTO schedule) puts the relay first on 0.1 % of pairs at 1 %
/// loss on the direct path and 2 % at 5 % loss, each for those few seconds,
/// while every relayed cold send saves about 750 ms. 250 ms covers the
/// scheduling noise between the two ends' races.
pub const RELAY_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// How long the race holds a connection over `path` with this `rtt`,
/// waiting for a better one, before taking it. Pure.
fn hold_grace(path: RacePath, rtt: std::time::Duration) -> std::time::Duration {
    if path.relayed() {
        RELAY_GRACE.max(rtt * 4)
    } else {
        preferred_grace(rtt)
    }
}

/// Take the race's winner from `set`: a connection of rank 0 at once, or,
/// once a worse one has authenticated, the best held when `grace` of the
/// best has passed with nothing better. The grace restarts whenever a better
/// connection is taken into hand, and starts at that authentication, never
/// at the start of the race: started at the start (#71 to this fix), it
/// capped the WHOLE race at `DIRECT_BUDGET / 4` (1.25 s), so on a path whose
/// handshake plus authentication takes longer (about 800 ms RTT with loss,
/// chaos finding 83e2d5588e) direct QUIC never won and every link fell back
/// to a WebRTC data channel that crawled there. The caller's `DIRECT_BUDGET`
/// still bounds the whole race. Errors are skipped (an unreachable candidate
/// is noise; an auth failure is traced).
///
/// `answered` is set by the race's futures when a QUIC handshake completed,
/// and `best_answered` holds the best rank whose handshake completed. On a
/// path that answered the race may run to `answered_budget` (from the start)
/// instead of ending at `budget`, in two cases, both only the authentication
/// left in flight on a path that works:
///
/// - nothing has authenticated yet;
/// - a connection is held and its grace ran out, but a better one's
///   handshake completed. Taking the held one then dropped the better
///   connection the other end was about to take (or had taken), and both
///   ends saw "connection lost" with zero frames right after DIRECT-CONNECT
///   ok (cold sends on send-slow-lossy-link). Waiting for it is consistent at
///   both ends: its handshake completes at the dialer first, so an acceptor
///   that saw it complete is matched by a dialer that waits too, and an end
///   that gave up on it closes it, which ends the other end's wait (its
///   future errors) on the held connection both have. An end cannot finish
///   authenticating a connection the other end gave up on before its own
///   handshake completed, so the two ends never take different ones.
async fn pick_preferred<T, S>(
    set: &mut S,
    rank: impl Fn(&T) -> u8,
    grace: impl Fn(&T) -> std::time::Duration,
    budget: std::time::Duration,
    answered: &AtomicBool,
    best_answered: &AtomicU8,
    answered_budget: std::time::Duration,
) -> Option<T>
where
    S: futures_util::Stream<Item = Result<T>> + Unpin,
{
    use futures_util::StreamExt;
    let mut held: Option<(T, u8)> = None;
    // Nothing authenticated within `budget`: no path. Once one has, the wait
    // for a better one is its grace, within the same budget (the caller's
    // WebRTC fallback runs on that clock), and a connection held when the
    // budget runs out is the winner, never dropped for the budget's sake.
    let start = tokio::time::Instant::now();
    let extended = start + answered_budget.max(budget);
    let mut end = start + budget;
    let mut grace_until: Option<tokio::time::Instant> = None;
    loop {
        let deadline = grace_until.map_or(end, |g| g.min(end));
        let next = match tokio::time::timeout_at(deadline, set.next()).await {
            Ok(v) => v,
            Err(_) => {
                let owed = match &held {
                    None => answered.load(Ordering::Relaxed),
                    Some((_, r)) => best_answered.load(Ordering::Relaxed) < *r,
                };
                let more = end < extended || grace_until.is_some_and(|g| g < end);
                if owed && more {
                    end = extended;
                    grace_until = None;
                    crate::hooks::debug(
                        "tunlion: direct handshake answered but not yet authenticated; extending the race",
                    );
                    continue;
                }
                return held.map(|(w, _)| w);
            }
        };
        let Some(res) = next else { return held.map(|(w, _)| w) };
        match res {
            Ok(w) => {
                let r = rank(&w);
                if r == 0 {
                    return Some(w);
                }
                if held.as_ref().is_none_or(|(_, h)| r < *h) {
                    grace_until = Some(tokio::time::Instant::now() + grace(&w));
                    held = Some((w, r));
                }
            }
            Err(e) => {
                // Auth failures are the negative-gate signal, make them
                // greppable. Dial failures (unreachable candidate) are noise.
                let s = e.to_string();
                if s.contains("DIRECT-AUTH-FAIL") {
                    crate::hooks::trace(&format!("tunlion: {s}"));
                }
            }
        }
    }
}

/// One more way into the race beside the candidates dialed from the shared
/// endpoint (design 4.4): its own endpoint, made ready asynchronously. A
/// relayed leg waits for this process's allocation and the peer's relayed
/// address, which a later offer may bring (trickle).
pub struct RaceLeg {
    pub ready: std::pin::Pin<Box<dyn std::future::Future<Output = Option<LegReady>> + Send>>,
}

/// A race leg ready to run (see [`RaceLeg`]).
pub struct LegReady {
    /// The endpoint the leg dials and accepts on; `None` dials from the
    /// race's shared endpoint (a plain socket to a peer's relayed address).
    pub endpoint: Option<Endpoint>,
    /// Dialed from `endpoint`: the address, the path it is, its route label.
    pub dials: Vec<(SocketAddr, RacePath, &'static str)>,
    /// How many inbound connections `endpoint` accepts, at most one per
    /// path the peer can dial it over.
    pub accepts: usize,
    /// The path and route label of an inbound connection from this remote
    /// address.
    pub inbound: Arc<dyn Fn(SocketAddr) -> (RacePath, &'static str) + Send + Sync>,
    /// The allocation of ours `endpoint` rides, when it does: a link won on
    /// it dies with the allocation and moves when the allocation rotates
    /// (`Transport::relay_allocation`).
    pub relay: Option<Arc<crate::relay::socket::RelaySocket>>,
}

/// The simultaneous-open race: run the acceptor AND dial every peer candidate
/// concurrently; the FIRST connection to pass the pair-secret MAC wins, the
/// rest are dropped. Returns an authenticated `Arc<dyn Transport>` or None
/// (caller then falls back to WebRTC). Bounded by `DIRECT_BUDGET`.
///
/// `endpoint` is the already-bound shared endpoint (so the advertised port is
/// the one we actually listen on). `peer_cands` are the peer's advertised
/// `ip:port` strings. `secret` is the pair secret (known-device only, rung 1).
pub async fn race_connect(
    context: &crate::TransportContext,
    endpoint: BoundEndpoint,
    peer_cands: Vec<String>,
    secret: &str,
    peer_id: String,
    attempt: AttemptId,
    my_uid: String,
    peer_uid: String,
    my_id: String,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    exchange: bool,
    peer_claimed: Option<SocketAddr>,
    server_public_dialed: Arc<AtomicBool>,
    answered: Arc<AtomicBool>,
) -> Option<UnreadTransport> {
    race_connect_answered(context, endpoint, peer_cands, secret, peer_id, attempt, my_uid, peer_uid, my_id, tx, "direct-quic", exchange, peer_claimed, server_public_dialed, answered).await
}

/// Same race, but with the route label parameterized so rung-2 (hole-punch) can
/// reuse this verbatim and emit `route: holepunched`. rung-1 calls the wrapper
/// above with `direct-quic`; nothing else about the race changes.
///
/// `exchange` is the negotiated observed-address exchange agreement: true only
/// when BOTH ends' transport-offers said `proto >= 2`. When either side is an
/// older build the frame is skipped on BOTH sides (byte-identical stream, no
/// hang, no misalignment), it is never read without the peer having agreed to
/// write it.
///
/// `peer_claimed` is the peer's wire-carried `server_public` claim, parsed. It
/// is UNTRUSTED: it only becomes a fact when the dial loop below actually
/// dials that address. `server_public_dialed` is set true exactly then and
/// nowhere else, so the relay fallback can say "dialed and never answered"
/// only about an address it dialed - never about a label that merely appeared
/// on the wire.
pub async fn race_connect_labeled(
    context: &crate::TransportContext,
    endpoint: BoundEndpoint,
    peer_cands: Vec<String>,
    secret: &str,
    peer_id: String,
    attempt: AttemptId,
    my_uid: String,
    peer_uid: String,
    my_id: String,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    route: &'static str,
    exchange: bool,
    peer_claimed: Option<SocketAddr>,
    server_public_dialed: Arc<AtomicBool>,
) -> Option<UnreadTransport> {
    let answered = Arc::new(AtomicBool::new(false));
    race_connect_answered(context, endpoint, peer_cands, secret, peer_id, attempt, my_uid, peer_uid, my_id, tx, route, exchange, peer_claimed, server_public_dialed, answered).await
}

/// `race_connect_labeled`, with `answered` set once a QUIC handshake with the
/// peer completed (see `DIRECT_ANSWERED_BUDGET`), so a caller that owns a
/// fallback clock of its own can tell a race that is still authenticating on
/// a working path from one that never reached the peer.
#[allow(clippy::too_many_arguments)]
pub async fn race_connect_answered(
    context: &crate::TransportContext,
    endpoint: BoundEndpoint,
    peer_cands: Vec<String>,
    secret: &str,
    peer_id: String,
    attempt: AttemptId,
    my_uid: String,
    peer_uid: String,
    my_id: String,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    route: &'static str,
    exchange: bool,
    peer_claimed: Option<SocketAddr>,
    server_public_dialed: Arc<AtomicBool>,
    answered: Arc<AtomicBool>,
) -> Option<UnreadTransport> {
    race_connect_legs(
        context,
        endpoint,
        peer_cands,
        secret,
        peer_id,
        attempt,
        my_uid,
        peer_uid,
        my_id,
        tx,
        route,
        exchange,
        peer_claimed,
        server_public_dialed,
        answered,
        RefusalSlot::default(),
        Vec::new(),
    )
    .await
    .map(|(t, _)| t)
}

/// `race_connect_answered` with more legs raced beside the shared endpoint's
/// (design 4.4: the relay beside rung 1, not after it). Every connection of
/// every leg goes through the one `pick_preferred`, ranked by `race_rank`, so
/// both ends take the same one. Returns the winner and its route label: the
/// shared endpoint's `route`, or the label of the leg path that won.
#[allow(clippy::too_many_arguments)]
/// Where a race leaves the sentence of a handshake the peer refused (a peer of
/// another link protocol version, or without the hybrid key exchange), for
/// the caller to hold as that peer's refusal: the race itself only loses.
pub type RefusalSlot = Arc<std::sync::Mutex<Option<String>>>;

pub async fn race_connect_legs(
    context: &crate::TransportContext,
    endpoint: BoundEndpoint,
    peer_cands: Vec<String>,
    secret: &str,
    peer_id: String,
    attempt: AttemptId,
    my_uid: String,
    peer_uid: String,
    my_id: String,
    tx: tokio::sync::mpsc::UnboundedSender<crate::net::Ev>,
    route: &'static str,
    exchange: bool,
    peer_claimed: Option<SocketAddr>,
    server_public_dialed: Arc<AtomicBool>,
    answered: Arc<AtomicBool>,
    refused: RefusalSlot,
    legs: Vec<RaceLeg>,
) -> Option<(UnreadTransport, &'static str)> {
    #[cfg(feature = "sim")]
    let endpoint = match endpoint {
        BoundEndpoint::Real(ep) => {
            if let Some(backend) = context.direct_backend() {
                return backend
                    .race_connect(SimDirectRaceReq {
                        local_port: ep.local_addr().map(|a| a.port()).unwrap_or(0),
                        peer_cands,
                        secret: secret.to_string(),
                        peer_id,
                        attempt,
                        my_uid,
                        peer_uid,
                        my_id,
                        tx,
                        route: route.to_string(),
                    })
                    .await
                    .map(|t| (t, route));
            }
            ep
        }
        BoundEndpoint::Sim { port } => {
            if let Some(backend) = context.direct_backend() {
                return backend
                    .race_connect(SimDirectRaceReq {
                        local_port: port,
                        peer_cands,
                        secret: secret.to_string(),
                        peer_id,
                        attempt,
                        my_uid,
                        peer_uid,
                        my_id,
                        tx,
                        route: route.to_string(),
                    })
                    .await
                    .map(|t| (t, route));
            }
            return None;
        }
    };
    let answerer = match answerer_for(&my_uid, &peer_uid, &my_id, &peer_id) {
        Ok(value) => value,
        Err(error) => {
            crate::hooks::debug(&format!("direct role election failed for peer {peer_id}: {error}"));
            return None;
        }
    };
    // The test-block knob only simulates a blocked rung-1 (direct-quic) path so
    // the WebRTC fallback gate can assert. It must NOT short-circuit rung-2, a
    // hole-punch race carries a distinct label. It returns BEFORE any dial, so
    // `server_public_dialed` stays false and the fallback attribution stays
    // silent - the gate's negative control for "we never got to the candidate".
    // With other legs (a relay) the blocked path is a black hole instead:
    // its futures never complete, as on a network that drops the packets,
    // and the other legs race as they would there.
    let blocked = route == "direct-quic" && test_block();
    if blocked {
        eprintln!("tunlion: DIRECT-BLOCKED (test), forcing WebRTC fallback");
        if legs.is_empty() {
            // Fallback gate: pretend the direct path is unreachable. Drop the
            // endpoint and let the budget expire so WebRTC takes over.
            tokio::time::sleep(DIRECT_BUDGET).await;
            endpoint.close(0u32.into(), b"test-block");
            return None;
        }
    }

    let tkey = transport_key(secret);

    // One future that resolves to an authenticated (conn, send, recv) or errors.
    async fn auth_conn(
        context: &crate::TransportContext,
        conn: quinn::Connection,
        tkey: [u8; 32],
        is_dialer: bool,
        exchange: bool,
    ) -> Result<(quinn::Connection, SendStream, RecvStream, bool)> {
        let (mut s, mut r) = authenticate(&conn, &tkey, is_dialer).await?;
        // #237: after auth, exchange the peer-observed address. The acceptor
        // tells the dialer the source address it saw the dialer connect from;
        // the dialer records it and supersedes the server's whoami assertion.
        // Only when BOTH ends agreed (proto >= 2 in their transport-offers),
        // so a mixed old/new fleet skips the frame on both sides instead of
        // hanging or misaligning the stream.
        exchange_observed_address(context, &conn, is_dialer, &mut s, &mut r, exchange).await?;
        Ok((conn, s, r, is_dialer))
    }

    /// Post-auth observed-address exchange (see `auth_conn`). The acceptor
    /// writes the dialer's source address (as the acceptor sees it); the dialer
    /// reads it and records it as its peer-observed public address. Framed as a
    /// 2-byte BE length + ASCII IP, read exactly by the dialer before the stream
    /// is handed to `DirectTransport`, so the transport's own framing stays
    /// aligned. Auth failures already dropped the connection, so both sides are
    /// authenticated here; a malformed frame just means no observation recorded.
    /// When `exchange` is false (either side predates #237's exchange) the frame
    /// is skipped on BOTH sides - the stream is byte-identical to the old
    /// protocol, so an old peer links fine and a clear refusal is surfaced by
    /// the caller (on_transport_offer) instead.
    async fn exchange_observed_address(
        context: &crate::TransportContext,
        conn: &quinn::Connection,
        is_dialer: bool,
        send: &mut SendStream,
        recv: &mut RecvStream,
        exchange: bool,
    ) -> Result<()> {
        if !exchange {
            return Ok(());
        }
        if is_dialer {
            // Defensive: a peer that AGREED to the exchange but never sends the
            // frame must not hang the direct link (a hang and a refusal are
            // indistinguishable to the operator). Time out, skip the exchange,
            // and keep the authenticated connection - the stream is clean on
            // our side, and a conforming peer wrote the frame immediately after
            // auth, so this only ever fires on an inconsistent build.
            let timeout_read = async {
                let mut lenb = [0u8; 2];
                recv.read_exact(&mut lenb).await.context("read observed-address length")?;
                let len = u16::from_be_bytes(lenb) as usize;
                if len > 64 {
                    anyhow::bail!("observed-address frame too long ({len})");
                }
                let mut buf = vec![0u8; len];
                recv.read_exact(&mut buf).await.context("read observed-address")?;
                Ok::<Vec<u8>, anyhow::Error>(buf)
            };
            match tokio::time::timeout(std::time::Duration::from_secs(3), timeout_read).await {
                Ok(Ok(buf)) => {
                    if let Ok(s) = std::str::from_utf8(&buf) {
                        if let Ok(ip) = s.trim().parse::<IpAddr>() {
                            record_observed_ip(context, ip).await;
                            crate::hooks::trace(&format!("tunlion: peer observed us from {ip}; supersedes whoami"));
                        }
                    }
                }
                Ok(Err(e)) => {
                    // A malformed frame is not an observation; the connection
                    // still works. Surface it so the operator can see it.
                    crate::hooks::debug(&format!("tunlion: observed-address exchange failed ({e}); skipping"));
                }
                Err(_) => {
                    crate::hooks::say("tunlion: peer agreed to the observed-address exchange but never sent the frame; skipping (inconsistent older build)");
                }
            }
        } else {
            let ip = conn.remote_address().ip();
            let b = ip.to_string();
            let bytes = b.as_bytes();
            if bytes.len() > u16::MAX as usize {
                anyhow::bail!("observed-address too long");
            }
            send.write_all(&(bytes.len() as u16).to_be_bytes()).await.context("write observed-address length")?;
            send.write_all(bytes).await.context("write observed-address")?;
        }
        Ok(())
    }

    /// One authenticated connection of the race and where it came from.
    struct Authed {
        conn: quinn::Connection,
        send: SendStream,
        recv: RecvStream,
        dialer: bool,
        path: RacePath,
        label: &'static str,
        /// The endpoint it rides, held for its lifetime.
        ep: Endpoint,
        /// It rides the shared endpoint (`endpoint`), which then stays open.
        shared: bool,
        /// The allocation of ours it rides (`LegReady::relay`).
        relay: Option<Arc<crate::relay::socket::RelaySocket>>,
    }
    type Attempt<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Authed>> + Send + 'a>>;

    // `answered` and `best_answered` are set when a QUIC handshake completed
    // (see `pick_preferred`).
    let best_answered = Arc::new(AtomicU8::new(u8::MAX));
    let handshook = {
        let answered = answered.clone();
        let best_answered = best_answered.clone();
        move |path: RacePath, dialer: bool| {
            answered.store(true, Ordering::Relaxed);
            best_answered.fetch_min(race_rank(path, preferred_connection(dialer, answerer)), Ordering::Relaxed);
        }
    };

    // Accept one inbound connection on `ep`, then auth as acceptor.
    #[allow(clippy::too_many_arguments)]
    async fn accept_one(
        context: &crate::TransportContext,
        ep: Endpoint,
        shared: bool,
        tkey: [u8; 32],
        exchange: bool,
        inbound: Arc<dyn Fn(SocketAddr) -> (RacePath, &'static str) + Send + Sync>,
        relay: Option<Arc<crate::relay::socket::RelaySocket>>,
        handshook: impl Fn(RacePath, bool) + Send,
    ) -> Result<Authed> {
        let incoming = ep.accept().await.ok_or_else(|| anyhow!("endpoint closed"))?;
        let conn = incoming.await.map_err(|e| handshake_error(e, "accept handshake"))?;
        let (path, label) = inbound(conn.remote_address());
        handshook(path, false);
        let (conn, send, recv, dialer) = auth_conn(context, conn, tkey, false, exchange).await?;
        Ok(Authed { conn, send, recv, dialer, path, label, ep, shared, relay })
    }

    // Dial `addr` from `ep`, then auth as dialer.
    #[allow(clippy::too_many_arguments)]
    async fn dial_one(
        context: &crate::TransportContext,
        ep: Endpoint,
        shared: bool,
        addr: SocketAddr,
        path: RacePath,
        label: &'static str,
        tkey: [u8; 32],
        exchange: bool,
        relay: Option<Arc<crate::relay::socket::RelaySocket>>,
        handshook: impl Fn(RacePath, bool) + Send,
    ) -> Result<Authed> {
        let connecting = ep.connect(addr, "filament-direct").context("connect")?;
        let conn = connecting.await.map_err(|e| handshake_error(e, "dial handshake"))?;
        handshook(path, true);
        let (conn, send, recv, dialer) = auth_conn(context, conn, tkey, true, exchange).await?;
        Ok(Authed { conn, send, recv, dialer, path, label, ep, shared, relay })
    }

    let mut futs: Vec<Attempt<'_>> = Vec::new();
    if blocked {
        // The black hole (see the test block above).
        futs.push(Box::pin(std::future::pending()));
    } else {
        // Acceptor side: accept exactly one inbound on the shared endpoint.
        // The deterministic winner fallback below depends on this bound
        // (one connection per path and direction); an accept loop requires a
        // new selection rule.
        let direct: Arc<dyn Fn(SocketAddr) -> (RacePath, &'static str) + Send + Sync> =
            Arc::new(move |_| (RacePath::Direct, route));
        futs.push(Box::pin(accept_one(context, endpoint.clone(), true, tkey, exchange, direct, None, handshook.clone())));
        // Dialer side: one future per candidate, auth as dialer.
        for cand in peer_cands {
            let Ok(addr) = cand.parse::<SocketAddr>() else { continue };
            // #237: the fallback attribution ("X never answered") is only honest
            // when the PEER CLAIMED server-asserted address, and only THAT address,
            // was actually dialed. Mark the flag at the candidate that equals the
            // claim (after a successful parse), so a claim that was never in the
            // dial set - or that does not even parse - can never be named by the
            // fallback. The fact and the sentence are tied to the same address.
            if dials_claimed(peer_claimed, &cand) {
                server_public_dialed.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            futs.push(Box::pin(dial_one(
                context,
                endpoint.clone(),
                true,
                addr,
                RacePath::Direct,
                route,
                tkey,
                exchange,
                None,
                handshook.clone(),
            )));
        }
    }

    // Each leg's connections join the race once the leg is ready.
    use futures_util::stream::{self, FuturesUnordered, StreamExt};
    type Leg<'a> = std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<Authed>> + Send + 'a>>;
    let mut streams: Vec<Leg<'_>> = vec![Box::pin(futs.into_iter().collect::<FuturesUnordered<_>>())];
    for leg in legs {
        let handshook = handshook.clone();
        let shared_ep = endpoint.clone();
        streams.push(Box::pin(
            stream::once(leg.ready)
                .map(move |ready| {
                    let set: FuturesUnordered<Attempt<'_>> = FuturesUnordered::new();
                    if let Some(r) = ready {
                        let shared = r.endpoint.is_none();
                        let ep = r.endpoint.unwrap_or_else(|| shared_ep.clone());
                        let relay = r.relay.clone();
                        for _ in 0..r.accepts {
                            set.push(Box::pin(accept_one(
                                context,
                                ep.clone(),
                                shared,
                                tkey,
                                exchange,
                                r.inbound.clone(),
                                relay.clone(),
                                handshook.clone(),
                            )));
                        }
                        for (addr, path, label) in r.dials {
                            set.push(Box::pin(dial_one(
                                context,
                                ep.clone(),
                                shared,
                                addr,
                                path,
                                label,
                                tkey,
                                exchange,
                                relay.clone(),
                                handshook.clone(),
                            )));
                        }
                    }
                    set
                })
                .flatten(),
        ));
    }

    let race = async {
        // A refused handshake loses its leg like any failure; its sentence is
        // kept for the caller, which holds it as the peer's refusal.
        let mut set = stream::select_all(streams).inspect(|r: &Result<Authed>| {
            if let Some(why) = r.as_ref().err().and_then(|e| e.downcast_ref::<handshake::HandshakeRefused>()) {
                *refused.lock().expect("refusal slot") = Some(why.line.to_string());
            }
        });
        // Prefer the better path, then the connection dialed by the
        // non-answerer (`race_rank`). If both directions authenticate, both
        // ends see and choose that same connection. If only one exists, both
        // ends fall back to that sole connection. The fallback is unique
        // because mutual authentication plus one accept per path bounds
        // successful connections to one per path and direction.
        pick_preferred(
            &mut set,
            |w: &Authed| race_rank(w.path, preferred_connection(w.dialer, answerer)),
            |w: &Authed| hold_grace(w.path, w.conn.rtt()),
            DIRECT_BUDGET,
            &answered,
            &best_answered,
            DIRECT_ANSWERED_BUDGET,
        )
        .await
    };

    // `pick_preferred` ends the race at DIRECT_BUDGET (DIRECT_ANSWERED_BUDGET
    // on a path that answered), keeping a connection it holds; this outer
    // bound is a backstop only.
    let winner = match tokio::time::timeout(DIRECT_ANSWERED_BUDGET + std::time::Duration::from_secs(1), race).await {
        Ok(Some(w)) => w,
        _ => {
            endpoint.close(0u32.into(), b"direct-timeout");
            return None;
        }
    };
    if !winner.shared {
        // Another leg won: the shared endpoint lost, as on a timeout.
        endpoint.close(0u32.into(), b"direct-timeout");
    }

    let Authed { conn, send, recv, path, label, ep: endpoint, relay, .. } = winner;
    // DEBUG, direct-connect diagnostic (the user-facing route label is the
    // `route:` line emitted in main.rs; this is the internal detail).
    crate::hooks::debug(&format!(
        "tunlion: DIRECT-CONNECT ok (route: {}) peer={} remote={}",
        label,
        peer_id,
        conn.remote_address()
    ));
    // The endpoint lives as long as the link's connection (one for the
    // waiter, one for the DirectTransport).
    let ep_for_transport = endpoint.clone();
    // One record of how the path ended, shared by the endpoint's watcher, the
    // reader and `path_life`: whichever sees the end first writes it.
    let lost_at_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    keep_endpoint_alive(endpoint, &conn, &peer_id, Some(lost_at_ms.clone()));
    let conn_id = conn.stable_id();
    #[cfg(debug_assertions)]
    crate::hooks::trace(&format!("[PRIMARY-MADE] conn_stable={conn_id} answerer={answerer}"));
    // Unread: the caller announces it (DirectReady) and only then does the
    // reader start, so no frame from the peer can be queued ahead of it.
    let unread = make_transport_unread_with(
        peer_id,
        conn,
        send,
        recv,
        tx,
        answerer,
        Some(ep_for_transport),
        true,
        Some(attempt),
        lost_at_ms,
    );
    if path.relayed() {
        unread.mark_relayed();
    }
    if let Some(socket) = relay {
        unread.ride_allocation(socket);
    }
    Some((unread, label))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod instance_context_tests {
    //! Two roots in one process, evaluated at the same time. Every read comes
    //! from the context passed in, never from a process-global installation.
    use super::*;
    use super::candidates::filter_local_ips;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[derive(Default)]
    struct Reads {
        setting: AtomicUsize,
        membership: AtomicUsize,
    }

    fn temp_root(tag: &str) -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fil-instance-context-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn read_config(path: &Path, key: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()?.lines().find_map(|line| {
            let (k, v) = line.split_once(char::is_whitespace)?;
            (k == key).then(|| v.trim().to_string())
        })
    }

    // The production CLI adapter decodes the on-disk `prefer` store
    // (`{"o": "...", "s": ...}`) before handing the value to the transport
    // callback; `filter_local_ips` therefore receives a plain order list. These
    // fixtures hold that decoded contract. The CLI adapter test asserts the
    // JSON-to-order decoding itself, so bypassing it cannot leave these tests
    // green while production prefer ordering is broken.

    fn disk_context(root: &Path) -> (crate::TransportContext, Arc<Reads>) {
        let reads = Arc::new(Reads::default());
        let setting_reads = reads.clone();
        let membership_reads = reads.clone();
        let config = root.join("config");
        let peer_config = root.join("config-peer");
        let membership = root.join("membership");
        let peer_membership = root.join("membership-peer");
        let context = crate::TransportContext::new(
            Some(crate::net::signaling_dns_cache_path(&root)),
            move |key, peer| {
                setting_reads.setting.fetch_add(1, Ordering::Relaxed);
                read_config(if peer.is_some() { &peer_config } else { &config }, key)
            },
            move |peer| {
                membership_reads.membership.fetch_add(1, Ordering::Relaxed);
                std::fs::read_to_string(if peer.is_some() {
                    &peer_membership
                } else {
                    &membership
                })
                .unwrap_or_default()
            },
        );
        (context, reads)
    }

    fn write(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
    }

    const IPS: [&str; 4] = ["10.1.2.3", "192.168.1.2", "172.16.1.1", "127.0.0.1"];

    fn candidates(context: &crate::TransportContext, peer: Option<&str>) -> Vec<String> {
        filter_local_ips(context, IPS.iter().map(|s| s.parse().unwrap()).collect(), peer)
            .into_iter()
            .map(|ip| ip.to_string())
            .collect()
    }

    #[test]
    fn distinct_roots_keep_membership_and_prefer_independent_and_live() {
        let a_root = temp_root("a");
        let b_root = temp_root("b");
        write(&a_root.join("config"), "prefer 192.168.0.0/16\n");
        write(
            &a_root.join("membership"),
            "{\"m\":\"only\",\"i\":\"10.0.0.0/8,192.168.0.0/16\"}",
        );
        write(&a_root.join("config-peer"), "prefer 172.16.0.0/12\n");
        write(
            &a_root.join("membership-peer"),
            "{\"m\":\"avoid\",\"i\":\"10.0.0.0/8\"}",
        );
        write(&b_root.join("config"), "prefer 172.16.0.0/12\n");
        write(
            &b_root.join("membership"),
            "{\"m\":\"only\",\"i\":\"10.0.0.0/8,172.16.0.0/12\"}",
        );
        write(&b_root.join("config-peer"), "prefer 192.168.0.0/16\n");
        write(
            &b_root.join("membership-peer"),
            "{\"m\":\"avoid\",\"i\":\"172.16.0.0/12\"}",
        );

        let (a, a_reads) = disk_context(&a_root);
        let (b, b_reads) = disk_context(&b_root);

        // Both expectations invert the input order (`10`, `192`, `172`, `loop`),
        // so they fail if `prefer` is ignored rather than merely filtered.
        assert_eq!(
            candidates(&a, None),
            vec!["192.168.1.2", "10.1.2.3", "127.0.0.1"]
        );
        assert_eq!(
            candidates(&b, None),
            vec!["172.16.1.1", "10.1.2.3", "127.0.0.1"]
        );
        // Production still gathers with peer=None; the peer-aware callback path
        // is exercised explicitly and stays independent per root. Both peer
        // expectations again put a later input address first.
        assert_eq!(
            candidates(&a, Some("dvps")),
            vec!["172.16.1.1", "192.168.1.2", "127.0.0.1"]
        );
        assert_eq!(
            candidates(&b, Some("dvps")),
            vec!["192.168.1.2", "10.1.2.3", "127.0.0.1"]
        );
        assert!(a_reads.setting.load(Ordering::Relaxed) > 0);
        assert!(a_reads.membership.load(Ordering::Relaxed) > 0);
        assert!(b_reads.setting.load(Ordering::Relaxed) > 0);
        assert!(b_reads.membership.load(Ordering::Relaxed) > 0);

        // Live read: changing A's files changes only A.
        write(&a_root.join("config"), "prefer 10.0.0.0/8\n");
        write(
            &a_root.join("membership"),
            "{\"m\":\"only\",\"i\":\"10.0.0.0/8,172.16.0.0/12\"}",
        );
        assert_eq!(
            candidates(&a, None),
            vec!["10.1.2.3", "172.16.1.1", "127.0.0.1"]
        );
        assert_eq!(
            candidates(&b, None),
            vec!["172.16.1.1", "10.1.2.3", "127.0.0.1"]
        );

        // Concurrent interleaving must not cross the roots either.
        std::thread::scope(|scope| {
            let a = a.clone();
            let b = b.clone();
            let ta = scope.spawn(move || candidates(&a, None));
            let tb = scope.spawn(move || candidates(&b, None));
            assert_eq!(
                ta.join().unwrap(),
                vec!["10.1.2.3", "172.16.1.1", "127.0.0.1"]
            );
            assert_eq!(
                tb.join().unwrap(),
                vec!["172.16.1.1", "10.1.2.3", "127.0.0.1"]
            );
        });

        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
    }

    #[test]
    fn observed_and_public_ip_caches_are_owned_by_one_context() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let a = crate::TransportContext::default();
            let a_clone = a.clone();
            let b = crate::TransportContext::default();
            let observed: IpAddr = "192.0.2.55".parse().unwrap();
            record_observed_ip(&a, observed).await;
            assert_eq!(observed_public_ip(&a).await, Some(observed));
            assert_eq!(observed_public_ip(&a_clone).await, Some(observed));
            assert_eq!(observed_public_ip(&b).await, None);

            *a.public_ip_cache().lock().await = Some(PubIpEntry {
                server: "https://signal.example".into(),
                ip: "203.0.113.9".parse().unwrap(),
                at: crate::clock::Instant::now(),
            });
            assert!(a.public_ip_cache().lock().await.is_some());
            assert!(b.public_ip_cache().lock().await.is_none());
        });
    }
}

#[cfg(test)]
mod frozen_protocol_literals {
    /// FROZEN PROTOCOL CONSTANTS: these must never be renamed.
    ///
    /// Each digest was computed from the ORIGINAL (pre-rename) literal with
    /// `printf '%s' '<literal>' | sha256sum` (a trailing `\0` is part of the
    /// bytes). A digest cannot be satisfied by a find-and-replace: if a rename
    /// touches one of these literals this test fails, and the literal is what
    /// must be put back.
    #[test]
    fn direct_transport_domains_are_frozen() {
        use sha2::{Digest, Sha256};
        for (name, bytes, digest) in [
            // `filament-direct/3`: a stream per lane (control, interactive,
            // background, bulk); builds of `filament-direct/2` (one data
            // lane) are refused at the handshake, no compatibility
            // (2026-12-26, owner decision; `/1` retired 2026-12-24).
            ("ALPN", super::ALPN,
             "2860a47fa77c46867524e66f47f5ba1dc85ec63da5df002b307d81d5cdc30774"),
            ("TRANSPORT_KEY_INFO", super::TRANSPORT_KEY_INFO,
             "8c62d12559ddea5e15363a835dcdea0213f91a0f7c6f3101004c9da5b3e31f31"),
            ("KEYING_MATERIAL_LABEL", super::KEYING_MATERIAL_LABEL,
             "18c02b845cdc4d9ecb86d1636555b26c1083a4c10f848d77bf022a9fec2df844"),
        ] {
            let got: String = Sha256::digest(bytes).as_slice().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, digest, "frozen protocol literal {name} changed");
        }
    }
}
