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

/// The HTTP Datagram header of CONNECT-IP (quarter stream id and context 0). Bare quinn
/// sends two dummy bytes, so both modes put the same number of bytes on the wire.
pub const FRAME: usize = 2;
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

static TUN_MTU: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The TUN run: the first datagram may be a full 1280-byte IPv6 packet, so the path MTU the
/// connection starts with must already hold it (the veth is 1500).
pub fn set_tun_mtu() {
    TUN_MTU.store(true, std::sync::atomic::Ordering::Relaxed);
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
    // An experiment switch, not a product setting: one datagram per send call, to see whether the kernel's
    // drop counters count datagrams or send batches.
    if std::env::var_os("MASQUE_NO_GSO").is_some() {
        tc.enable_segmentation_offload(false);
    }
    if TUN_MTU.load(std::sync::atomic::Ordering::Relaxed) {
        tc.initial_mtu(1400);
    }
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
                if d.len() >= FRAME + 16 {
                    let b = &d[FRAME..];
                    st.flood.lock().unwrap().note(u64::from_be_bytes(b[..8].try_into().unwrap()), u64::from_be_bytes(b[8..16].try_into().unwrap()), b.len());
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

/// This process's CPU time in ms (user + system), from /proc/self/stat; ticks are 10 ms.
pub fn cpu_ms() -> u64 {
    let t = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = t.rsplit(')').next().unwrap_or("");
    let f: Vec<&str> = rest.split_whitespace().collect();
    let g = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    (g(11) + g(12)) * 10
}

/// Drop and discard counters of this process's network namespace, by name: the UDP and IP
/// MIB fields that count packets lost on the receive path, and the interfaces' own
/// drop and error counters (summed over every interface but lo). Names are fixed.
pub fn ns_counters() -> std::collections::BTreeMap<String, u64> {
    let mut m = std::collections::BTreeMap::new();
    let t = std::fs::read_to_string("/proc/net/snmp").unwrap_or_default();
    for proto in ["Udp", "Ip"] {
        let mut it = t.lines().filter(|l| l.starts_with(&format!("{proto}:")));
        let (Some(h), Some(v)) = (it.next(), it.next()) else { continue };
        let want: &[&str] = if proto == "Udp" { &["InErrors", "RcvbufErrors", "InCsumErrors", "MemErrors"] } else { &["InDiscards", "InHdrErrors", "InAddrErrors", "InNoRoutes", "OutDiscards"] };
        for (k, x) in h.split_whitespace().zip(v.split_whitespace()).skip(1) {
            if want.contains(&k) {
                m.insert(format!("{}_{}", proto.to_lowercase(), k), x.parse().unwrap_or(0));
            }
        }
    }
    for f in ["rx_dropped", "tx_dropped", "rx_errors", "tx_errors"] {
        let mut sum = 0;
        for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
            if e.file_name() != "lo" {
                sum += std::fs::read_to_string(e.path().join("statistics").join(f)).ok().and_then(|x| x.trim().parse::<u64>().ok()).unwrap_or(0);
            }
        }
        m.insert(format!("if_{f}"), sum);
    }
    m
}

pub fn ns_line_pub() -> String {
    ns_line(&ns_counters())
}

fn ns_line(m: &std::collections::BTreeMap<String, u64>) -> String {
    m.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ")
}

fn ns_parse(l: &str) -> std::collections::BTreeMap<String, u64> {
    l.split_whitespace().filter_map(|w| w.split_once('=')).filter_map(|(k, v)| Some((k.to_string(), v.parse().ok()?))).collect()
}

fn ns_delta_json(a: &std::collections::BTreeMap<String, u64>, b: &std::collections::BTreeMap<String, u64>) -> String {
    format!("{{{}}}", a.iter().map(|(k, v)| format!("\"{k}\":{}", v.saturating_sub(b.get(k).copied().unwrap_or(0)))).collect::<Vec<_>>().join(","))
}

/// Kernel input-backlog drops and squeezes, summed over CPUs (not per namespace).
pub fn softnet() -> (u64, u64) {
    let t = std::fs::read_to_string("/proc/net/softnet_stat").unwrap_or_default();
    t.lines().fold((0, 0), |(d, q), l| {
        let f: Vec<u64> = l.split_whitespace().map(|x| u64::from_str_radix(x, 16).unwrap_or(0)).collect();
        (d + f.get(1).copied().unwrap_or(0), q + f.get(2).copied().unwrap_or(0))
    })
}

/// Counters that do not reset between runs are reported as the change over this run.
struct Before {
    err: (u64, u64, u64),
    srv_err: (u64, u64, u64),
    cpu: u64,
    srv_cpu: u64,
    lost: u64,
    ce: u64,
    soft: (u64, u64),
    ns: std::collections::BTreeMap<String, u64>,
    srv_ns: std::collections::BTreeMap<String, u64>,
}

async fn before(c: &Client, ctl: &quinn::Connection, data: &quinn::Connection) -> Result<Before> {
    let st = data.stats();
    Ok(Before {
        err: udp_errors(),
        srv_err: server_udp(c, ctl).await?,
        cpu: cpu_ms(),
        srv_cpu: kv(&c.ctl(ctl, "cpu").await?, "ms"),
        lost: st.path.lost_packets,
        ce: st.path.congestion_events,
        soft: softnet(),
        ns: ns_counters(),
        srv_ns: ns_parse(&c.ctl(ctl, "nsc").await?),
    })
}

/// The run's diagnostics as JSON. `cpu_end` is the client's CPU time when the timed
/// part of the run ended (the wait for the send buffer to empty is not part of it).
async fn after(c: &Client, ctl: &quinn::Connection, data: &quinn::Connection, b: &Before, cpu_end: u64, extra: &str) -> Result<String> {
    let (e, se) = (sub(udp_errors(), b.err), sub(server_udp(c, ctl).await?, b.srv_err));
    let st = data.stats();
    let q = c.ctl(ctl, "qstats").await?;
    let sn = softnet();
    Ok(format!(
        "{{{extra}\"client_udp_rcvbuf_errors\":{},\"server_udp_rcvbuf_errors\":{},\"client_udp_sndbuf_errors\":{},\"server_udp_sndbuf_errors\":{},\"softnet_dropped\":{},\"softnet_squeezed\":{},\"client_ns\":{},\"server_ns\":{},\"lost_packets\":{},\"congestion_events\":{},\"cwnd_end\":{},\"rtt_ms\":{:.2},\"client_cpu_ms\":{},\"server_cpu_ms\":{},\"client_udp_tx_datagrams\":{},\"client_udp_tx_ios\":{},\"server_udp_rx_datagrams\":{},\"server_udp_rx_ios\":{},\"server_lost_packets\":{}}}",
        e.1, se.1, e.2, se.2, sn.0 - b.soft.0, sn.1 - b.soft.1,
        ns_delta_json(&ns_counters(), &b.ns), ns_delta_json(&ns_parse(&c.ctl(ctl, "nsc").await?), &b.srv_ns),
        st.path.lost_packets - b.lost, st.path.congestion_events - b.ce, st.path.cwnd, st.path.rtt.as_secs_f64() * 1e3,
        cpu_end - b.cpu, kv(&c.ctl(ctl, "cpu").await?, "ms") - b.srv_cpu,
        st.udp_tx.datagrams, st.udp_tx.ios, kv(&q, "rx_datagrams"), kv(&q, "rx_ios"), kv(&q, "lost")
    ))
}

/// UDP error counters of the server's namespace, over the control stream.
async fn server_udp(c: &Client, ctl: &quinn::Connection) -> Result<(u64, u64, u64)> {
    let l = c.ctl(ctl, "snmp").await?;
    Ok((kv(&l, "in"), kv(&l, "rcvbuf"), kv(&l, "sndbuf")))
}

fn sub(a: (u64, u64, u64), b: (u64, u64, u64)) -> (u64, u64, u64) {
    (a.0 - b.0, a.1 - b.1, a.2 - b.2)
}

/// A fresh endpoint, socket and control connection: no run shares congestion state
/// or socket buffers with another.
async fn fresh(server: &str) -> Result<(Client, quinn::Connection)> {
    let c = Client::new(server.parse()?)?;
    let ctl = c.connect("bench").await?;
    Ok((c, ctl))
}

async fn stream_run(server: &str) -> Result<(f64, String)> {
    let (c, ctl) = fresh(server).await?;
    let data = c.connect("bench").await?; // the server's newest connection is the one measured
    let b = before(&c, &ctl, &data).await?;
    let (mut tx, mut rx) = data.open_bi().await?;
    tx.write_all(b"U").await?;
    let chunk = vec![0u8; 65536];
    let end = Instant::now() + RUN;
    while Instant::now() < end {
        tx.write_all(&chunk).await?;
    }
    tx.finish()?;
    let r = rx.read_to_end(16).await?;
    let (n, ns) = (u64::from_be_bytes(r[..8].try_into()?), u64::from_be_bytes(r[8..16].try_into()?));
    let mbit = n as f64 * 8.0 / ns as f64 * 1e3;
    Ok((mbit, after(&c, &ctl, &data, &b, cpu_ms(), &format!("\"mbit\":{mbit:.1},")).await?))
}

/// The one sender both modes use: a template of the whole datagram (frame header and
/// payload) is copied once per packet, the run and sequence numbers are written at
/// `off`, and the datagram waits for room in quinn's send buffer; there is no spin.
/// Returns (datagrams handed over, client CPU ms when the timed part ended).
async fn send_flood(conn: &quinn::Connection, template: &[u8], off: usize, epoch: u64) -> Result<(u64, u64)> {
    let end = Instant::now() + RUN;
    let mut seq = 0u64;
    while Instant::now() < end {
        let mut d = template.to_vec();
        d[off..off + 8].copy_from_slice(&epoch.to_be_bytes());
        d[off + 8..off + 16].copy_from_slice(&seq.to_be_bytes());
        conn.send_datagram_wait(Bytes::from(d)).await?;
        seq += 1;
    }
    Ok((seq, cpu_ms()))
}

async fn quinn_flood_run(server: &str, epoch: u64) -> Result<Result1> {
    let (c, ctl) = fresh(server).await?;
    let data = c.connect("bench").await?;
    let cap = data.datagram_send_buffer_space();
    let b = before(&c, &ctl, &data).await?;
    c.ctl(&ctl, &format!("flood reset {epoch}")).await?;
    let template = vec![0u8; FRAME + PKT];
    let (seq, cpu_end) = send_flood(&data, &template, FRAME, epoch).await?;
    while data.datagram_send_buffer_space() < cap {
        tokio::task::yield_now().await; // outside the timed part: every datagram is with the socket
    }
    finish_flood(&c, &ctl, &data, &b, seq, cpu_end).await
}

async fn finish_flood(c: &Client, ctl: &quinn::Connection, data: &quinn::Connection, b: &Before, sent: u64, cpu_end: u64) -> Result<Result1> {
    let line = c.ctl(ctl, "flood").await?;
    let (unique, nanos, bytes) = (kv(&line, "unique"), kv(&line, "nanos"), kv(&line, "bytes"));
    let extra = format!("\"sent\":{sent},\"unique\":{unique},\"dup\":{},\"stale\":{},", kv(&line, "dup"), kv(&line, "stale"));
    Ok(Result1 {
        mbit: if nanos == 0 { 0.0 } else { bytes as f64 * 8.0 / nanos as f64 * 1e3 },
        loss_pct: 100.0 * (1.0 - unique as f64 / sent as f64),
        diag: after(c, ctl, data, b, cpu_end, &extra).await?,
    })
}

/// A CONNECT-IP session on a fresh connection: (client, control conn, data conn, datagram header, src, dst).
async fn cip_open(server: &str) -> Result<(Client, quinn::Connection, quinn::Connection, Vec<u8>, [u8; 16], [u8; 16])> {
    cip_open_port(server, 9).await
}

/// As [`cip_open`], with the one port the client is granted on the serving device.
async fn cip_open_port(server: &str, port: u16) -> Result<(Client, quinn::Connection, quinn::Connection, Vec<u8>, [u8; 16], [u8; 16])> {
    let (c, ctl) = fresh(server).await?;
    let hexkey = hex(&c.pubkey);
    let own: std::net::Ipv6Addr = c.ctl(&ctl, "own").await?.trim().parse()?;
    let assigned = filament_overlay::addr_from_pubkey(&c.pubkey);
    c.ctl(&ctl, &format!("client add {hexkey}")).await?;
    c.ctl(&ctl, &format!("grant {hexkey} port {port}")).await?;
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
    if got[0].addr != std::net::IpAddr::V6(assigned) {
        return Err(anyhow!("assigned {}, expected {assigned}", got[0].addr));
    }
    // HTTP Datagram framing (RFC 9297) is a varint and a context ID.
    let mut hdr = Vec::new();
    capsule::put_varint(&mut hdr, stream.id().into_inner() / 4);
    hdr.push(0);
    // the send half stays open for the life of the connection: closing it ends the session
    let (s, mut r) = stream.split();
    tokio::spawn(async move {
        let _keep = (s, send_req); // h3 closes the connection when the last request handle goes
        while let Ok(Some(_)) = r.recv_data().await {}
        std::future::pending::<()>().await
    });
    Ok((c, ctl, conn, hdr, assigned.octets(), own.octets()))
}

fn udp_packet(src: [u8; 16], dst: [u8; 16], epoch: u64, seq: u64) -> Vec<u8> {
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
}

async fn cip_flood_run(server: &str, epoch: u64) -> Result<Result1> {
    let (c, ctl, conn, hdr, src, dst) = cip_open(server).await?;
    let cap = conn.datagram_send_buffer_space();
    let b = before(&c, &ctl, &conn).await?;
    c.ctl(&ctl, &format!("flood reset {epoch}")).await?;
    let mut template = hdr.clone();
    template.extend_from_slice(&udp_packet(src, dst, 0, 0));
    let (seq, cpu_end) = send_flood(&conn, &template, hdr.len() + 48, epoch).await?;
    while conn.datagram_send_buffer_space() < cap {
        tokio::task::yield_now().await;
    }
    finish_flood(&c, &ctl, &conn, &b, seq, cpu_end).await
}

async fn cip_ping_run(server: &str) -> Result<Vec<f64>> {
    let (_c, _ctl, conn, hdr, src, dst) = cip_open(server).await?;
    let mut lat = Vec::new();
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
    Ok(lat)
}

async fn quinn_ping_run(server: &str) -> Result<Vec<f64>> {
    let (c, _ctl) = fresh(server).await?;
    let data = c.connect("bench").await?;
    let (mut tx, mut rx) = data.open_bi().await?;
    tx.write_all(b"P").await?;
    let mut lat = Vec::new();
    for _ in 0..PINGS {
        let t = Instant::now();
        tx.write_all(&[1]).await?;
        let mut b = [0u8; 1];
        rx.read_exact(&mut b).await?;
        lat.push(t.elapsed().as_secs_f64() * 1e3);
    }
    Ok(lat)
}

/// One run of one phase, on its own connection, endpoint and socket, written as JSON.
/// The caller (the namespace script) loops over runs, so it can read the kernel's
/// counters around each one.
pub async fn run(server: &str, mode: &str, phase: &str, epoch: u64, out: &str) -> Result<()> {
    let head = format!("\"mode\":\"{mode}\",\"phase\":\"{phase}\",\"epoch\":{epoch},\"packet_bytes\":{PKT},\"run_seconds\":{}", RUN.as_secs());
    let body = match (mode, phase) {
        ("quinn", "stream") => {
            let (m, d) = stream_run(server).await?;
            format!("\"mbit\":{m:.1},\"diag\":{d}")
        }
        ("quinn", "flood") | ("connect-ip", "flood") => {
            let r = if mode == "quinn" { quinn_flood_run(server, epoch).await? } else { cip_flood_run(server, epoch).await? };
            format!("\"mbit\":{:.1},\"loss_pct\":{:.4},\"diag\":{}", r.mbit, r.loss_pct, r.diag)
        }
        ("quinn", "ping") | ("connect-ip", "ping") => {
            let mut lat = if mode == "quinn" { quinn_ping_run(server).await? } else { cip_ping_run(server).await? };
            format!("\"ping_ms_median\":{:.3},\"ping_ms_p99\":{:.3}", pct(&mut lat.clone(), 0.5), pct(&mut lat, 0.99))
        }
        _ => return Err(anyhow!("mode quinn|connect-ip, phase stream|flood|ping (stream is quinn only)")),
    };
    std::fs::write(out, format!("{{{head},{body}}}\n"))?;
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

/// The client end of the TCP-through-the-tunnel run. Opens one CONNECT-IP session granted TCP
/// port 5201, prints `assigned=<addr> own=<addr>`, waits for a line on stdin (the script has by then
/// given the TUN its address and route), then carries packets between the TUN and the session until
/// it is killed.
pub async fn tun_client(server: &str, ifname: &str, stats_file: &str) -> Result<()> {
    set_tun_mtu();
    let tun = Arc::new(crate::tun::Tun::open(ifname)?);
    let (_c, _ctl, conn, hdr, src, dst) = cip_open_port(server, 5201).await?;
    println!("assigned={} own={}", std::net::Ipv6Addr::from(src), std::net::Ipv6Addr::from(dst));
    let mut line = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut tokio::io::BufReader::new(tokio::io::stdin()), &mut line).await?;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let n_up = Arc::new(AtomicU64::new(0));
    let n_too_big = Arc::new(AtomicU64::new(0));
    let n_down = Arc::new(AtomicU64::new(0));
    let n_down_bad = Arc::new(AtomicU64::new(0));
    let n_down_drop = Arc::new(AtomicU64::new(0));
    let ns0 = ns_start();
    let up = {
        let (tun, conn, hdr, n_up, n_too_big) = (tun.clone(), conn.clone(), hdr.clone(), n_up.clone(), n_too_big.clone());
        tokio::spawn(async move {
            loop {
                let p = tun.read().await?;
                n_up.fetch_add(1, Relaxed);
                let mut d = Vec::with_capacity(hdr.len() + p.len());
                d.extend_from_slice(&hdr);
                d.extend_from_slice(&p);
                match conn.send_datagram_wait(Bytes::from(d)).await {
                    Ok(()) => {}
                    Err(quinn::SendDatagramError::TooLarge) => {
                        n_too_big.fetch_add(1, Relaxed);
                    }
                    Err(e) => return Err::<(), anyhow::Error>(e.into()),
                }
            }
        })
    };
    let conn2 = conn.clone();
    let (d_down, d_bad, d_drop) = (n_down.clone(), n_down_bad.clone(), n_down_drop.clone());
    let down = tokio::spawn(async move {
        loop {
            let d = conn.read_datagram().await?;
            if d.len() > hdr.len() && d[..hdr.len()] == hdr[..] {
                d_down.fetch_add(1, Relaxed);
                if !tun.write(&d[hdr.len()..]) {
                    d_drop.fetch_add(1, Relaxed);
                }
            } else {
                d_bad.fetch_add(1, Relaxed);
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    });
    // the script writes "stop" when iperf3 is done: the counters of this run, then exit
    let stop = tokio::spawn(async move {
        let mut line = String::new();
        let mut r = tokio::io::BufReader::new(tokio::io::stdin());
        let _ = tokio::io::AsyncBufReadExt::read_line(&mut r, &mut line).await;
    });
    tokio::select! { r = up => r??, r = down => r??, _ = stop => {} }
    let json = format!(
        "{{\"side\":\"client\",\"tun_read_sent\":{},\"datagram_too_large\":{},\"datagrams_to_tun\":{},\"datagrams_unframed\":{},\"tun_write_dropped\":{},\"conn\":{},\"ns\":{}}}\n",
        n_up.load(Relaxed), n_too_big.load(Relaxed), n_down.load(Relaxed), n_down_bad.load(Relaxed), n_down_drop.load(Relaxed), conn_json(&conn2), ns_since_json(&ns0)
    );
    std::fs::write(stats_file, json)?;
    Ok(())
}

/// One connection's transport counters, as JSON, for the TUN run's stats file.
pub fn conn_json(c: &quinn::Connection) -> String {
    let s = c.stats();
    format!(
        "{{\"lost_packets\":{},\"congestion_events\":{},\"cwnd\":{},\"rtt_ms\":{:.2},\"udp_tx_datagrams\":{},\"udp_tx_ios\":{},\"udp_rx_datagrams\":{},\"udp_rx_ios\":{},\"frame_tx_datagram\":{},\"frame_rx_datagram\":{}}}",
        s.path.lost_packets, s.path.congestion_events, s.path.cwnd, s.path.rtt.as_secs_f64() * 1e3,
        s.udp_tx.datagrams, s.udp_tx.ios, s.udp_rx.datagrams, s.udp_rx.ios, s.frame_tx.datagram, s.frame_rx.datagram
    )
}

pub fn ns_since_json(start: &std::collections::BTreeMap<String, u64>) -> String {
    ns_delta_json(&ns_counters(), start)
}

pub fn ns_start() -> std::collections::BTreeMap<String, u64> {
    ns_counters()
}
