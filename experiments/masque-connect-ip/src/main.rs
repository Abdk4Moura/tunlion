//! Phase 2 prototype: a CONNECT-IP server over quinn + h3, deciding every packet
//! with tunlion_access::filter. Loopback, userspace: no TUN. A standard client
//! (quic-go's connect-ip-go) is the other end; see ../goclient.

mod bench;
#[path = "../../../crates/filament-peerloop/src/l3/connect_ip/capsule.rs"]
mod capsule;
mod gate;
#[path = "/var/tmp/masque/tree/crates/filament-signal/src/hybrid_kx.rs"]
mod hybrid_kx;
mod tun;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use bytes::{Buf, Bytes};
use h3::ext::Protocol;
use h3_datagram::datagram_handler::HandleDatagramsExt;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch};
use tunlion_access::filter::{Conntrack, Own};

use gate::{Counters, Key, Rules, Verdict};

enum Msg {
    Capsule(Vec<u8>),
    Close,
}

struct State {
    rules: Mutex<Rules>,
    counters: Mutex<Counters>,
    changed: watch::Sender<u64>,
    sessions: Mutex<Vec<(Key, mpsc::UnboundedSender<Msg>)>>,
    ct: Mutex<Conntrack<Key>>,
    flood: Mutex<bench::Flood>,
    last_conn: Mutex<Option<quinn::Connection>>,
    drain: Mutex<Option<mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>>>,
    own: Own,
    own_addr: IpAddr,
    start: Instant,
    /// The TUN of `serve-tun`: accepted packets are written to it, and what it reads goes to the session.
    tun: Option<Arc<tun::Tun>>,
    tun_out: Mutex<Option<mpsc::Sender<Bytes>>>,
}

impl State {
    fn bump(&self, k: &str) {
        let mut c = self.counters.lock().unwrap();
        c.bump(k);
        let total = c.0.values().sum();
        drop(c);
        if self.changed.receiver_count() > 0 {
            self.changed.send_replace(total); // only a `wait` command is listening; no waker per packet otherwise
        }
    }
    /// Tell every session of `key` its current routes, or close it when the key
    /// is no longer enrolled. Called after any rule change.
    fn readvertise(&self, key: &Key) {
        let rules = self.rules.lock().unwrap();
        let sessions = self.sessions.lock().unwrap();
        for (_, tx) in sessions.iter().filter(|(k, _)| k == key) {
            let _ = tx.send(match rules.clients.get(key) {
                Some(c) => Msg::Capsule(advert(self.own_addr, c)),
                None => Msg::Close,
            });
        }
    }
}

fn advert(own: IpAddr, c: &gate::ClientRules) -> Vec<u8> {
    let r: Vec<_> = gate::advertised(own, c).into_iter().map(|(start, end)| capsule::Range { start, end, proto: 0 }).collect();
    capsule::route_advertisement(&r)
}

#[derive(Debug)]
struct AnyEd25519Client(Arc<CryptoProvider>);

// The handshake proves the client holds the key of the certificate it sent; who
// that key is, and what it may do, is decided after, from the enrolled keys.
impl ClientCertVerifier for AnyEd25519Client {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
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

/// The Ed25519 key of a client certificate, or None for any other key type.
fn client_key(der: &[u8]) -> Option<Key> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let spki = cert.public_key();
    (spki.algorithm.algorithm.to_id_string() == "1.3.101.112").then_some(())?;
    spki.subject_public_key.data.as_ref().try_into().ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Option<Key> {
    (s.len() == 64 && s.is_ascii()).then_some(())?;
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(k)
}

fn tls_config(kx: &str) -> Result<(rustls::ServerConfig, Key, String)> {
    let provider = Arc::new(match kx {
        "hybrid-only" => hybrid_kx::peer_provider(),
        "hybrid-first" => hybrid_kx::server_provider(),
        "classical" => rustls::crypto::ring::default_provider(),
        other => return Err(anyhow!("--kx {other}: hybrid-only, hybrid-first or classical")),
    });
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let cert = rcgen::CertificateParams::new(vec!["proxy".into()])?.self_signed(&kp)?;
    let spki_sha256 = hex(ring::digest::digest(&ring::digest::SHA256, &kp.public_key_der()).as_ref());
    *SPKI.lock().unwrap() = spki_sha256.clone();
    let server_key: Key = kp.public_key_raw().try_into().map_err(|_| anyhow!("ed25519 key length"))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyEd25519Client(provider)))
        .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())))?;
    cfg.alpn_protocols = vec![b"h3".to_vec(), b"bench".to_vec()];
    Ok((cfg, server_key, spki_sha256))
}

static SPKI: Mutex<String> = Mutex::new(String::new());

type Conn = h3_quinn::Connection;
type Dg = h3_datagram::datagram_handler::DatagramSender<<Conn as h3_datagram::quic_traits::DatagramConnectionExt<Bytes>>::SendDatagramHandler, Bytes>;
type Rd = h3_datagram::datagram_handler::DatagramReader<<Conn as h3_datagram::quic_traits::DatagramConnectionExt<Bytes>>::RecvDatagramHandler>;
type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn serve(inc: quinn::Incoming, st: Arc<State>) -> Result<()> {
    let conn = match inc.await {
        Ok(c) => c,
        Err(e) => {
            st.bump("handshake_failed");
            return Err(e.into());
        }
    };
    *st.last_conn.lock().unwrap() = Some(conn.clone());
    if conn.handshake_data().and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok()).and_then(|d| d.protocol) == Some(b"bench".to_vec()) {
        return bench::serve_bench(conn, st).await;
    }
    let key = conn
        .peer_identity()
        .and_then(|i| i.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|c| c.first().and_then(|c| client_key(c)));
    let mut h3c: h3::server::Connection<Conn, Bytes> =
        h3::server::builder().enable_extended_connect(true).enable_datagram(true).build(h3_quinn::Connection::new(conn.clone())).await?;
    let mut reader = Some(h3c.get_datagram_reader());
    while let Some(resolver) = h3c.accept().await? {
        let (req, mut stream) = resolver.resolve_request().await?;
        let is_ip = req.method() == http::Method::CONNECT && req.extensions().get::<Protocol>() == Some(&Protocol::CONNECT_IP);
        let enrolled = key.filter(|k| st.rules.lock().unwrap().clients.contains_key(k));
        let (Some(key), true, true) = (enrolled, is_ip, reader.is_some()) else {
            let (status, why) = if !is_ip {
                (400, "refused_not_connect_ip")
            } else if enrolled.is_none() {
                (403, "refused_not_enrolled")
            } else {
                (409, "refused_second_request")
            };
            st.bump(why);
            stream.send_response(http::Response::builder().status(status).body(())?).await?;
            stream.finish().await?;
            continue;
        };
        st.bump("sessions");
        let sid = stream.id();
        let sender = h3c.get_datagram_sender(sid);
        let reader = reader.take().expect("checked above");
        let st2 = st.clone();
        tokio::spawn(async move {
            if let Err(e) = session(st2.clone(), key, stream, reader, sender, sid).await {
                eprintln!("session ended: {e:#}");
            }
            st2.sessions.lock().unwrap().retain(|(k, _)| k != &key);
            st2.bump("sessions_ended");
        });
    }
    Ok(())
}

async fn session(st: Arc<State>, key: Key, mut stream: Stream, mut reader: Rd, mut sender: Dg, sid: h3::quic::StreamId) -> Result<()> {
    stream.send_response(http::Response::builder().status(200).header("capsule-protocol", "?1").body(())?).await?;
    let assigned = IpAddr::V6(filament_overlay::addr_from_pubkey(&key));
    let (tx, mut rx) = mpsc::unbounded_channel();
    st.sessions.lock().unwrap().push((key, tx.clone()));
    let first = advert(st.own_addr, &st.rules.lock().unwrap().clients[&key]);
    let assign = capsule::address_assign(&[capsule::Assigned { request_id: 0, addr: assigned, prefix_len: 128 }]);
    stream.send_data(Bytes::from(assign)).await?;
    stream.send_data(Bytes::from(first)).await?;
    st.bump("assigned");
    let (mut send, mut recv) = stream.split();

    // Capsules from the client: ADDRESS_REQUEST is answered with the derived address.
    let rd = async move {
        let mut buf: Vec<u8> = Vec::new();
        while let Some(mut chunk) = recv.recv_data().await? {
            while chunk.has_remaining() {
                let n = chunk.chunk().len();
                buf.extend_from_slice(chunk.chunk());
                chunk.advance(n);
            }
            while let Some((ty, v, used)) = capsule::next_capsule(&buf) {
                if ty == capsule::ADDRESS_REQUEST {
                    let list = capsule::parse_address_list(v).ok_or_else(|| anyhow!("bad ADDRESS_REQUEST"))?;
                    let out: Vec<_> = list.iter().map(|a| capsule::Assigned { request_id: a.request_id, addr: assigned, prefix_len: 128 }).collect();
                    let _ = tx.send(Msg::Capsule(capsule::address_assign(&out)));
                }
                buf.drain(..used);
            }
        }
        anyhow::Ok(())
    };
    let wr = async move {
        while let Some(m) = rx.recv().await {
            match m {
                Msg::Capsule(c) => send.send_data(Bytes::from(c)).await?,
                Msg::Close => {
                    send.finish().await?;
                    break;
                }
            }
        }
        anyhow::Ok(())
    };
    let st2 = st.clone();
    let (ttx, mut trx) = mpsc::channel::<Bytes>(8192);
    if st.tun.is_some() {
        *st.tun_out.lock().unwrap() = Some(ttx.clone());
    }
    let (dtx, mut drx) = mpsc::unbounded_channel::<tokio::sync::oneshot::Sender<()>>();
    *st.drain.lock().unwrap() = Some(dtx);
    let dg = async move {
        let _hold = ttx; // keeps the channel open when there is no TUN
        loop {
            let d = tokio::select! {
                biased;
                Some(p) = trx.recv() => {
                    let mut out = Vec::with_capacity(p.len() + 1);
                    out.push(0u8);
                    out.extend_from_slice(&p);
                    if sender.send_datagram(Bytes::from(out)).is_err() {
                        st2.bump("tun_send_err");
                    }
                    continue;
                }
                Some(ack) = drx.recv() => {
                    // no more than what already arrived: poll once, hand over what is queued
                    while let Some(Ok(d)) = futures_util::FutureExt::now_or_never(reader.read_datagram()) {
                        handle(&st2, &key, assigned, sid, d, &mut sender);
                    }
                    let _ = ack.send(());
                    continue;
                }
                d = reader.read_datagram() => d?,
            };
            handle(&st2, &key, assigned, sid, d, &mut sender);
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    tokio::select! { r = rd => r, r = wr => r, r = dg => r }
}

/// One HTTP Datagram from the client: context 0 is an IP packet, decided by the filter.
fn handle<B: Buf>(st2: &State, key: &Key, assigned: IpAddr, sid: h3::quic::StreamId, d: h3_datagram::datagram::Datagram<B>, sender: &mut Dg) {
    let key = *key;
    if d.stream_id() != sid {
        st2.bump("drop_other_stream");
        return;
    }
    let payload = d.into_payload();
    let Some((ctx, n)) = capsule::get_varint(payload.chunk()) else {
        st2.bump("drop_no_context");
        return;
    };
    if ctx != 0 {
        st2.bump("drop_unknown_context");
        return;
    }
    let pkt = &payload.chunk()[n..];
    let now = st2.start.elapsed().as_secs();
    let v = {
        let rules = st2.rules.lock().unwrap();
        let ct = st2.ct.lock().unwrap();
        gate::inbound(&key, assigned, &st2.own, &rules, &ct, now, pkt)
    };
    match v {
        Verdict::Drop(why) => st2.bump(&format!("drop_{why}")),
        Verdict::Pass => {
            st2.bump("delivered");
            if pkt.len() >= 64 && pkt[0] >> 4 == 6 && pkt[6] == 17 {
                st2.flood.lock().unwrap().note(u64::from_be_bytes(pkt[48..56].try_into().unwrap()), u64::from_be_bytes(pkt[56..64].try_into().unwrap()), pkt.len());
            }
            if let Some(t) = &st2.tun {
                if !t.write(pkt) {
                    st2.bump("tun_write_drop");
                }
                return;
            }
            if let Some(r) = gate::echo_reply(pkt) {
                let mut out = vec![0u8];
                out.extend_from_slice(&r);
                let _ = sender.send_datagram(Bytes::from(out));
                st2.bump("echo_replied");
            }
        }
    }
}

/// Line protocol on a loopback TCP port, for the test driver.
///   client add|del <hexkey>      grant|revoke <hexkey> route <cidr>|port <n>
///   addr <hexkey>                wait <counter> <n>   (blocks until counter >= n)
///   stats
async fn control(st: Arc<State>, l: tokio::net::TcpListener) {
    while let Ok((s, _)) = l.accept().await {
        let st = st.clone();
        tokio::spawn(async move {
            let (r, mut w) = s.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let reply = command(&st, &line).await.unwrap_or_else(|e| format!("error {e}"));
                if w.write_all(format!("{reply}\n").as_bytes()).await.is_err() {
                    return;
                }
            }
        });
    }
}

async fn command(st: &Arc<State>, line: &str) -> Result<String> {
    let w: Vec<&str> = line.split_whitespace().collect();
    match w.as_slice() {
        ["client", op @ ("add" | "del"), k] => {
            let k = unhex(k).context("key")?;
            {
                let mut r = st.rules.lock().unwrap();
                if *op == "add" {
                    r.clients.entry(k).or_default();
                } else {
                    r.clients.remove(&k);
                }
            }
            st.readvertise(&k);
            Ok("ok".into())
        }
        [op @ ("grant" | "revoke"), k, what, val] => {
            let k = unhex(k).context("key")?;
            {
                let mut r = st.rules.lock().unwrap();
                let c = r.clients.get_mut(&k).context("not enrolled")?;
                match (*what, *op) {
                    ("route", "grant") => c.routes.insert(val.parse().map_err(|_| anyhow!("cidr"))?),
                    ("route", _) => c.routes.remove(&val.parse().map_err(|_| anyhow!("cidr"))?),
                    ("lie", "grant") => c.lies.insert(val.parse().map_err(|_| anyhow!("cidr"))?),
                    ("lie", _) => c.lies.remove(&val.parse().map_err(|_| anyhow!("cidr"))?),
                    ("port", "grant") => c.ports.insert(val.parse()?),
                    ("port", _) => c.ports.remove(&val.parse()?),
                    _ => return Err(anyhow!("route or port")),
                };
            }
            st.readvertise(&k);
            Ok("ok".into())
        }
        ["addr", k] => Ok(filament_overlay::addr_from_pubkey(&unhex(k).context("key")?).to_string()),
        ["wait", name, n] => {
            let n: u64 = n.parse()?;
            let mut rx = st.changed.subscribe();
            loop {
                if st.counters.lock().unwrap().get(name) >= n {
                    return Ok("ok".into());
                }
                rx.changed().await?;
            }
        }
        ["own"] => Ok(st.own_addr.to_string()),
        ["flood", "reset", e] => {
            st.flood.lock().unwrap().reset(e.parse()?);
            Ok("ok".into())
        }
        ["flood"] => {
            // let the datagram reader take everything that arrived before this request
            let tx = st.drain.lock().unwrap().clone();
            if let Some(tx) = tx {
                let (a, b) = tokio::sync::oneshot::channel();
                if tx.send(a).is_ok() {
                    let _ = b.await;
                }
            }
            Ok(st.flood.lock().unwrap().line())
        }
        ["nsc"] => Ok(bench::ns_line_pub()),
        ["cpu"] => Ok(format!("ms={}", bench::cpu_ms())),
        ["qstats"] => {
            let c = st.last_conn.lock().unwrap().clone().context("no connection")?;
            let s = c.stats();
            Ok(format!("rx_datagrams={} rx_ios={} lost={}", s.udp_rx.datagrams, s.udp_rx.ios, s.path.lost_packets))
        }
        ["snmp"] => {
            let (i, r, s) = bench::udp_errors();
            Ok(format!("in={i} rcvbuf={r} sndbuf={s}"))
        }
        ["stats"] => Ok(st.counters.lock().unwrap().0.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ")),
        _ => Err(anyhow!("unknown command")),
    }
}

/// `masque-bench serve <addr>`: the listener for the benchmark namespace.
async fn serve_main(addr: &str) -> Result<()> {
    let (st, ep, _ctl) = start("hybrid-only", addr.parse()?, None).await?;
    println!("ready");
    while let Some(inc) = ep.accept().await {
        let st = st.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(inc, st).await {
                eprintln!("connection ended: {e:#}");
            }
        });
    }
    Ok(())
}

/// The TCP-through-the-tunnel server: one TUN, the serving side of CONNECT-IP.
/// Prints `ready own=<overlay address>` when listening. The script gives the TUN that address.
async fn serve_tun(addr: &str, ifname: &str, stats_file: &str) -> Result<()> {
    bench::set_tun_mtu();
    let tun = Arc::new(tun::Tun::open(ifname)?);
    let (st, ep, _ctl) = start("hybrid-only", addr.parse()?, Some(tun.clone())).await?;
    println!("ready own={}", st.own_addr);
    // a line on stdin ("stop") writes this run's counters to the stats file and ends the process
    let (st3, file, ns0) = (st.clone(), stats_file.to_string(), bench::ns_start());
    tokio::spawn(async move {
        let mut line = String::new();
        let _ = tokio::io::AsyncBufReadExt::read_line(&mut BufReader::new(tokio::io::stdin()), &mut line).await;
        let counters: Vec<String> = st3.counters.lock().unwrap().0.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        let conn = st3.last_conn.lock().unwrap().clone().map(|c| bench::conn_json(&c)).unwrap_or_else(|| "null".into());
        let json = format!("{{\"side\":\"server\",\"counters\":{{{}}},\"conn\":{conn},\"ns\":{}}}\n", counters.join(","), bench::ns_since_json(&ns0));
        let _ = std::fs::write(&file, json);
        std::process::exit(0);
    });
    let st2 = st.clone();
    tokio::spawn(async move {
        loop {
            let Ok(p) = tun.read().await else { break };
            let tx = st2.tun_out.lock().unwrap().clone();
            match tx {
                Some(tx) => {
                    if tx.try_send(Bytes::from(p)).is_err() {
                        st2.bump("tun_queue_full");
                    }
                }
                None => st2.bump("tun_no_session"),
            }
        }
    });
    while let Some(inc) = ep.accept().await {
        let st = st.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(inc, st).await {
                eprintln!("connection ended: {e:#}");
            }
        });
    }
    Ok(())
}

async fn start(kx: &str, bind: SocketAddr, tun: Option<Arc<tun::Tun>>) -> Result<(Arc<State>, quinn::Endpoint, tokio::net::TcpListener)> {
    let (tls, server_key, _spki) = tls_config(kx)?;
    let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(qsc));
    sc.transport_config(bench::transport());
    let ep = quinn::Endpoint::server(sc, bind)?;
    let ctl = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let own_addr = IpAddr::V6(filament_overlay::addr_from_pubkey(&server_key));
    let (changed, _) = watch::channel(0);
    let st = Arc::new(State {
        rules: Mutex::default(),
        counters: Mutex::default(),
        changed,
        sessions: Mutex::default(),
        ct: Mutex::default(),
        flood: Mutex::default(),
        last_conn: Mutex::default(),
        drain: Mutex::default(),
        own: Own { addrs: vec![own_addr], overlays: vec![filament_overlay::prefix_cidr().parse().map_err(|_| anyhow!("prefix"))?], relayed: vec![] },
        own_addr,
        start: Instant::now(),
        tun,
        tun_out: Mutex::default(),
    });
    Ok((st, ep, ctl))
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut kx = "hybrid-first".to_string();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match argv.first().map(String::as_str) {
        Some("run") if argv.len() == 6 => return bench::run(&argv[1], &argv[2], &argv[3], argv[4].parse()?, &argv[5]).await,
        Some("serve") if argv.len() == 2 => return serve_main(&argv[1]).await,
        Some("serve-tun") if argv.len() == 4 => return serve_tun(&argv[1], &argv[2], &argv[3]).await,
        Some("tun-client") if argv.len() == 4 => return bench::tun_client(&argv[1], &argv[2], &argv[3]).await,
        _ => {}
    }
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--kx" => kx = args.next().context("--kx value")?,
            other => return Err(anyhow!("unknown argument {other}")),
        }
    }
    let (st, ep, ctl) = start(&kx, SocketAddr::from(([127, 0, 0, 1], 0)), None).await?;
    let own_addr = st.own_addr;
    let spki = SPKI.lock().unwrap().clone();
    println!("ready quic={} ctl={} spki_sha256={} own={} kx={}", ep.local_addr()?, ctl.local_addr()?, spki, own_addr, kx);
    tokio::spawn(control(st.clone(), ctl));
    while let Some(inc) = ep.accept().await {
        let st = st.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(inc, st).await {
                eprintln!("connection ended: {e:#}");
            }
        });
    }
    Ok(())
}
