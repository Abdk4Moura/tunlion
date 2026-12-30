//! masque-bench: Phase 3. The same listener serves ALPN "bench" (bare quinn: streams,
//! datagrams, ping) and "h3" (CONNECT-IP). The control stream on "bench" has NO
//! authentication: it exists for the isolated benchmark namespace only.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use bytes::{Buf, Bytes};
use h3::ext::Protocol;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{capsule, hex, hybrid_kx, Conn, State};

pub const PKT: usize = 1000; // IP packet bytes, and the bare datagram size
pub const RUN: Duration = Duration::from_secs(10);
pub const RUNS: usize = 3;
pub const PINGS: usize = 200;

/// What the receiver saw of one run. A datagram carries (epoch, seq); a datagram of
/// another epoch is stale (counted, never part of this run), and a seq seen twice
/// is a duplicate (counted, never part of unique).
#[derive(Default, Debug)]
pub struct Flood {
    pub epoch: u64,
    seen: Vec<u64>,
    pub unique: u64,
    pub dup: u64,
    pub stale: u64,
    pub bytes: u64,
    pub first: Option<Instant>,
    pub last: Option<Instant>,
}

impl Flood {
    pub fn reset(&mut self, epoch: u64) {
        *self = Flood { epoch, ..Default::default() };
    }
    pub fn note(&mut self, epoch: u64, seq: u64, len: usize) {
        if epoch != self.epoch {
            self.stale += 1;
            return;
        }
        let (w, b) = ((seq / 64) as usize, seq % 64);
        if self.seen.len() <= w {
            self.seen.resize(w + 1, 0);
        }
        if self.seen[w] >> b & 1 == 1 {
            self.dup += 1;
            return;
        }
        self.seen[w] |= 1 << b;
        let now = Instant::now();
        self.first.get_or_insert(now);
        self.last = Some(now);
        self.unique += 1;
        self.bytes += len as u64;
    }
    pub fn line(&self) -> String {
        let nanos = match (self.first, self.last) {
            (Some(a), Some(b)) => b.duration_since(a).as_nanos(),
            _ => 0,
        };
        format!("unique={} dup={} stale={} bytes={} nanos={}", self.unique, self.dup, self.stale, self.bytes, nanos)
    }
}

/// UDP counters of this process's network namespace: (InErrors, RcvbufErrors, SndbufErrors).
pub fn udp_errors() -> (u64, u64, u64) {
    let t = std::fs::read_to_string("/proc/net/snmp").unwrap_or_default();
    let mut it = t.lines().filter(|l| l.starts_with("Udp:"));
    let (Some(h), Some(v)) = (it.next(), it.next()) else { return (0, 0, 0) };
    let get = |k: &str| h.split_whitespace().position(|x| x == k).and_then(|p| v.split_whitespace().nth(p)?.parse().ok()).unwrap_or(0);
    (get("InErrors"), get("RcvbufErrors"), get("SndbufErrors"))
}

pub fn transport() -> Arc<quinn::TransportConfig> {
    // The values of direct_transport_config (filament-transport handshake.rs):
    // CUBIC, 16 MiB stream window, 32 MiB connection window, 1 MiB datagram buffers.
    let mut tc = quinn::TransportConfig::default();
    tc.keep_alive_interval(Some(Duration::from_secs(7)));
    tc.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    tc.receive_window(quinn::VarInt::from_u32(33_554_432));
    tc.send_window(16 * 1024 * 1024);
    tc.datagram_receive_buffer_size(Some(1024 * 1024));
    tc.datagram_send_buffer_size(1024 * 1024);
    Arc::new(tc)
}

/// The bare-quinn side of the listener.
pub async fn serve_bench(conn: quinn::Connection, st: Arc<State>) -> Result<()> {
    let dg = {
        let (conn, st) = (conn.clone(), st.clone());
        let (dtx, mut drx) = tokio::sync::mpsc::unbounded_channel::<tokio::sync::oneshot::Sender<()>>();
        *st.drain.lock().unwrap() = Some(dtx);
        tokio::spawn(async move {
            let note = |d: &Bytes| {
                if d.len() >= 16 {
                    st.flood.lock().unwrap().note(u64::from_be_bytes(d[..8].try_into().unwrap()), u64::from_be_bytes(d[8..16].try_into().unwrap()), d.len());
                }
            };
            loop {
                tokio::select! {
                    biased;
                    Some(ack) = drx.recv() => {
                        // everything that arrived before the control request is queued in quinn
                        while let Some(Ok(d)) = futures_util::FutureExt::now_or_never(conn.read_datagram()) {
                            note(&d);
                        }
                        let _ = ack.send(());
                    }
                    r = conn.read_datagram() => match r {
                        Ok(d) => note(&d),
                        Err(_) => break,
                    },
                }
            }
        })
    };
    loop {
        let (mut tx, mut rx) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(_) => break,
        };
        let st = st.clone();
        tokio::spawn(async move {
            let mut tag = [0u8; 1];
            if rx.read_exact(&mut tag).await.is_err() {
                return;
            }
            match tag[0] {
                b'C' => {
                    let line = String::from_utf8_lossy(&rx.read_to_end(4096).await.unwrap_or_default()).to_string();
                    let reply = crate::command(&st, line.trim()).await.unwrap_or_else(|e| format!("error {e}"));
                    let _ = tx.write_all(reply.as_bytes()).await;
                    let _ = tx.finish();
                }
                b'U' => {
                    let t0 = Instant::now();
                    let mut buf = vec![0u8; 65536];
                    let mut n = 0u64;
                    while let Ok(Some(k)) = rx.read(&mut buf).await {
                        n += k as u64;
                    }
                    let mut out = n.to_be_bytes().to_vec();
                    out.extend_from_slice(&(t0.elapsed().as_nanos() as u64).to_be_bytes());
                    let _ = tx.write_all(&out).await;
                    let _ = tx.finish();
                }
                b'P' => {
                    let mut b = [0u8; 1];
                    while rx.read_exact(&mut b).await.is_ok() {
                        if tx.write_all(&b).await.is_err() {
                            break;
                        }
                    }
                }
                _ => {}
            }
        });
    }
    dg.abort();
    Ok(())
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);
impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

struct Client {
    ep: quinn::Endpoint,
    server: std::net::SocketAddr,
    cfgs: std::collections::HashMap<&'static str, quinn::ClientConfig>,
    pubkey: [u8; 32],
}

impl Client {
    fn new(server: std::net::SocketAddr) -> Result<Client> {
        let provider = Arc::new(hybrid_kx::peer_provider());
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let cert = rcgen::CertificateParams::new(vec!["client".into()])?.self_signed(&kp)?;
        let mut cfgs = std::collections::HashMap::new();
        for alpn in ["bench", "h3"] {
            let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(provider.clone())))
                .with_client_auth_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())))?;
            tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
            let mut cc = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
            cc.transport_config(transport());
            cfgs.insert(alpn, cc);
        }
        let bind: std::net::SocketAddr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse()?;
        Ok(Client { ep: quinn::Endpoint::client(bind)?, server, cfgs, pubkey: kp.public_key_raw().try_into().map_err(|_| anyhow!("key"))? })
    }
    async fn connect(&self, alpn: &'static str) -> Result<quinn::Connection> {
        Ok(self.ep.connect_with(self.cfgs[alpn].clone(), self.server, "proxy")?.await?)
    }
    async fn ctl(&self, c: &quinn::Connection, line: &str) -> Result<String> {
        let (mut tx, mut rx) = c.open_bi().await?;
        tx.write_all(format!("C{line}\n").as_bytes()).await?;
        tx.finish()?;
        Ok(String::from_utf8(rx.read_to_end(4096).await?)?)
    }
}

fn kv(line: &str, k: &str) -> u64 {
    line.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}="))).and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn median(v: &mut Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[(v.len() - 1) / 2]
}

fn pct(v: &mut Vec<f64>, p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[(((v.len() - 1) as f64) * p).round() as usize]
}

/// One flood run as the sender and receiver saw it.
struct Result1 {
    mbit: f64,
    loss_pct: f64,
    diag: String,
}

/// loss = 1 - unique received / sent, over the same run; the sender had handed every
/// datagram to the socket (its buffer is empty) before the receiver was asked.
fn flood_result(line: &str, sent: u64, c_err: (u64, u64, u64), s_err: (u64, u64, u64), conn: &quinn::Connection) -> Result1 {
    let (unique, nanos, bytes) = (kv(line, "unique"), kv(line, "nanos"), kv(line, "bytes"));
    let st = conn.stats();
    Result1 {
        mbit: if nanos == 0 { 0.0 } else { bytes as f64 * 8.0 / nanos as f64 * 1e3 },
        loss_pct: 100.0 * (1.0 - unique as f64 / sent as f64),
        diag: format!(
            "{{\"sent\":{sent},\"unique\":{unique},\"dup\":{},\"stale\":{},\"client_udp_rcvbuf_errors\":{},\"server_udp_rcvbuf_errors\":{},\"client_udp_sndbuf_errors\":{},\"server_udp_sndbuf_errors\":{},\"cwnd\":{},\"lost_packets\":{},\"congestion_events\":{},\"rtt_ms\":{:.2}}}",
            kv(line, "dup"), kv(line, "stale"), c_err.1, s_err.1, c_err.2, s_err.2,
            st.path.cwnd, st.path.lost_packets, st.path.congestion_events, st.path.rtt.as_secs_f64() * 1e3
        ),
    }
}

/// UDP error counters of the server's namespace, over the control stream.
async fn server_udp(c: &Client, ctl: &quinn::Connection) -> Result<(u64, u64, u64)> {
    let l = c.ctl(ctl, "snmp").await?;
    Ok((kv(&l, "in"), kv(&l, "rcvbuf"), kv(&l, "sndbuf")))
}

fn sub(a: (u64, u64, u64), b: (u64, u64, u64)) -> (u64, u64, u64) {
    (a.0 - b.0, a.1 - b.1, a.2 - b.2)
}

pub async fn run(server: &str, mode: &str, out: &str) -> Result<()> {
    let c = Client::new(server.parse()?)?;
    let ctl = c.connect("bench").await?;
    let mut json = vec![format!("\"mode\":\"{mode}\""), format!("\"packet_bytes\":{PKT}"), format!("\"run_seconds\":{}", RUN.as_secs())];
    let mut lat = Vec::new();
    let mut dg_mbit = Vec::new();
    let mut dg_loss = Vec::new();
    let mut diag: Vec<String> = Vec::new();
    match mode {
        "quinn" => {
            let mut stream_mbit = Vec::new();
            for _ in 0..RUNS {
                let (mut tx, mut rx) = ctl.open_bi().await?;
                tx.write_all(b"U").await?;
                let chunk = vec![0u8; 65536];
                let end = Instant::now() + RUN;
                while Instant::now() < end {
                    tx.write_all(&chunk).await?;
                }
                tx.finish()?;
                let r = rx.read_to_end(16).await?;
                let (n, ns) = (u64::from_be_bytes(r[..8].try_into()?), u64::from_be_bytes(r[8..16].try_into()?));
                stream_mbit.push(n as f64 * 8.0 / ns as f64 * 1e3);
            }
            {
                let st = ctl.stats();
                json.push(format!("\"stream_conn_stats\":{{\"cwnd\":{},\"lost_packets\":{},\"congestion_events\":{},\"rtt_ms\":{:.2},\"client_udp_rcvbuf_errors\":{},\"server_udp_rcvbuf_errors\":{}}}", st.path.cwnd, st.path.lost_packets, st.path.congestion_events, st.path.rtt.as_secs_f64() * 1e3, udp_errors().1, server_udp(&c, &ctl).await?.1));
            }
            json.push(format!("\"stream_mbit\":{:?}", stream_mbit));
            json.push(format!("\"stream_mbit_median\":{:.1}", median(&mut stream_mbit)));
            let cap = ctl.datagram_send_buffer_space();
            for run in 0..RUNS as u64 {
                let (e0, s0) = (udp_errors(), server_udp(&c, &ctl).await?);
                c.ctl(&ctl, &format!("flood reset {}", run + 1)).await?;
                let end = Instant::now() + RUN;
                let mut seq = 0u64;
                while Instant::now() < end {
                    if ctl.datagram_send_buffer_space() >= PKT {
                        let mut d = vec![0u8; PKT];
                        d[..8].copy_from_slice(&(run + 1).to_be_bytes());
                        d[8..16].copy_from_slice(&seq.to_be_bytes());
                        ctl.send_datagram(Bytes::from(d))?;
                        seq += 1;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
                while ctl.datagram_send_buffer_space() < cap {
                    tokio::task::yield_now().await; // every datagram is with the socket
                }
                let line = c.ctl(&ctl, "flood").await?;
                let r = flood_result(&line, seq, sub(udp_errors(), e0), sub(server_udp(&c, &ctl).await?, s0), &ctl);
                dg_mbit.push(r.mbit);
                dg_loss.push(r.loss_pct);
                diag.push(r.diag);
            }
            let (mut tx, mut rx) = ctl.open_bi().await?;
            tx.write_all(b"P").await?;
            for _ in 0..PINGS {
                let t = Instant::now();
                tx.write_all(&[1]).await?;
                let mut b = [0u8; 1];
                rx.read_exact(&mut b).await?;
                lat.push(t.elapsed().as_secs_f64() * 1e3);
            }
        }
        "connect-ip" => {
            let hexkey = hex(&c.pubkey);
            let own: std::net::Ipv6Addr = c.ctl(&ctl, "own").await?.trim().parse()?;
            let assigned = filament_overlay::addr_from_pubkey(&c.pubkey);
            c.ctl(&ctl, &format!("client add {hexkey}")).await?;
            c.ctl(&ctl, &format!("grant {hexkey} port 9")).await?;
            let conn = c.connect("h3").await?;
            let (mut driver, mut send_req): (h3::client::Connection<Conn, Bytes>, _) =
                h3::client::builder().enable_extended_connect(true).enable_datagram(true).build(h3_quinn::Connection::new(conn.clone())).await?;
            tokio::spawn(async move {
                let _ = driver.wait_idle().await;
            });
            let req = http::Request::builder().method(http::Method::CONNECT).uri("https://proxy/vpn").extension(Protocol::CONNECT_IP).body(())?;
            let mut stream = send_req.send_request(req).await?;
            let rsp = stream.recv_response().await?;
            if rsp.status() != 200 {
                return Err(anyhow!("CONNECT-IP refused: {}", rsp.status()));
            }
            // the first capsule is ADDRESS_ASSIGN
            let mut buf = Vec::new();
            let got = loop {
                let mut chunk = stream.recv_data().await?.ok_or_else(|| anyhow!("closed before ADDRESS_ASSIGN"))?;
                while chunk.has_remaining() {
                    let n = chunk.chunk().len();
                    buf.extend_from_slice(chunk.chunk());
                    chunk.advance(n);
                }
                if let Some((ty, v, _)) = capsule::next_capsule(&buf) {
                    assert_eq!(ty, capsule::ADDRESS_ASSIGN);
                    break capsule::parse_address_list(v).ok_or_else(|| anyhow!("bad assign"))?;
                }
            };
            let got = got[0].addr;
            if got != std::net::IpAddr::V6(assigned) {
                return Err(anyhow!("assigned {got}, expected {assigned}"));
            }
            // HTTP Datagram framing (RFC 9297) is a varint and a context ID; written here
            // so the client side needs nothing of h3 but the request.
            let mut hdr = Vec::new();
            capsule::put_varint(&mut hdr, stream.id().into_inner() / 4);
            hdr.push(0);
            // keep reading the request stream so capsules never back up
            let (_s, mut r) = stream.split();
            tokio::spawn(async move { while let Ok(Some(_)) = r.recv_data().await {} });
            let src = assigned.octets();
            let dst = own.octets();
            let udp = |epoch: u64, seq: u64| -> Vec<u8> {
                let mut p = vec![0u8; PKT];
                p[0] = 0x60;
                p[4..6].copy_from_slice(&((PKT - 40) as u16).to_be_bytes());
                p[6] = 17;
                p[7] = 64;
                p[8..24].copy_from_slice(&src);
                p[24..40].copy_from_slice(&dst);
                p[40..42].copy_from_slice(&40000u16.to_be_bytes());
                p[42..44].copy_from_slice(&9u16.to_be_bytes());
                p[44..46].copy_from_slice(&((PKT - 40) as u16).to_be_bytes());
                p[48..56].copy_from_slice(&epoch.to_be_bytes());
                p[56..64].copy_from_slice(&seq.to_be_bytes());
                p
            };
            let cap = conn.datagram_send_buffer_space();
            for run in 0..RUNS as u64 {
                let (e0, s0) = (udp_errors(), server_udp(&c, &ctl).await?);
                c.ctl(&ctl, &format!("flood reset {}", run + 1)).await?;
                let end = Instant::now() + RUN;
                let mut seq = 0u64;
                while Instant::now() < end {
                    if conn.datagram_send_buffer_space() >= PKT + hdr.len() {
                        let mut d = hdr.clone();
                        d.extend_from_slice(&udp(run + 1, seq));
                        conn.send_datagram(Bytes::from(d))?;
                        seq += 1;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
                while conn.datagram_send_buffer_space() < cap {
                    tokio::task::yield_now().await;
                }
                let line = c.ctl(&ctl, "flood").await?;
                let r = flood_result(&line, seq, sub(udp_errors(), e0), sub(server_udp(&c, &ctl).await?, s0), &conn);
                dg_mbit.push(r.mbit);
                dg_loss.push(r.loss_pct);
                diag.push(r.diag);
            }
            // ping: ICMPv6 echo to the serving device, one at a time
            for i in 0..PINGS {
                let mut m = vec![128u8, 0, 0, 0, 0, 1, (i >> 8) as u8, i as u8];
                let mut pseudo = Vec::new();
                pseudo.extend_from_slice(&src);
                pseudo.extend_from_slice(&dst);
                pseudo.extend_from_slice(&(m.len() as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 58]);
                let cs = csum(&[&pseudo, &m]);
                m[2..4].copy_from_slice(&cs.to_be_bytes());
                let mut p = vec![0x60, 0, 0, 0, 0, m.len() as u8, 58, 64];
                p.extend_from_slice(&src);
                p.extend_from_slice(&dst);
                p.extend_from_slice(&m);
                let mut d = hdr.clone();
                d.extend_from_slice(&p);
                let t = Instant::now();
                conn.send_datagram(Bytes::from(d))?;
                let pl = conn.read_datagram().await?;
                if pl.get(hdr.len() + 40).copied() != Some(129) {
                    return Err(anyhow!("not an echo reply"));
                }
                lat.push(t.elapsed().as_secs_f64() * 1e3);
            }
        }
        other => return Err(anyhow!("mode {other}: quinn or connect-ip")),
    }
    json.push(format!("\"dgram_mbit\":{:?}", dg_mbit));
    json.push(format!("\"dgram_mbit_median\":{:.1}", median(&mut dg_mbit.clone())));
    json.push(format!("\"dgram_loss_pct\":{:?}", dg_loss));
    json.push(format!("\"dgram_runs\":[{}]", diag.join(",")));
    json.push(format!("\"ping_ms_median\":{:.3}", pct(&mut lat.clone(), 0.5)));
    json.push(format!("\"ping_ms_p99\":{:.3}", pct(&mut lat, 0.99)));
    std::fs::write(out, format!("{{{}}}\n", json.join(",")))?;
    println!("{}", std::fs::read_to_string(out)?);
    Ok(())
}

fn csum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for p in parts {
        for &b in *p {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, b])),
                None => odd = Some(b),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duplicate_and_a_stale_epoch_never_count_as_received() {
        let mut f = Flood::default();
        f.reset(2);
        f.note(2, 0, 1000);
        f.note(2, 1, 1000);
        f.note(2, 1, 1000); // a duplicate
        f.note(1, 5, 1000); // the previous run's straggler
        assert_eq!((f.unique, f.dup, f.stale, f.bytes), (2, 1, 1, 2000));
    }

    #[test]
    fn loss_cannot_be_negative_when_every_received_seq_was_sent() {
        let mut f = Flood::default();
        f.reset(1);
        (0..10u64).for_each(|s| f.note(1, s, 1));
        (0..10u64).for_each(|s| f.note(1, s, 1)); // all again
        assert!(f.unique <= 10);
        assert_eq!(f.dup, 10);
    }
}
