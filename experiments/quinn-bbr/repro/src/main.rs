//! Standalone repro: quinn 0.11 BBR's bandwidth estimate on a shaped path.
//!
//! A client streams bulk data to a server through a userspace "bottleneck"
//! UDP relay (token bucket at RATE kbit/s, one-way DELAY ms, a FIFO of QUEUE
//! bytes). Every second it prints the client's congestion window, smoothed
//! RTT, bytes acknowledged and the relay's queue backlog, for the controller
//! named by CC (bbr | cubic | newreno).
//!
//!   CC=bbr RATE=1000 DELAY=50 QUEUE=262144 SECS=30 cargo run --release
use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket as StdUdp};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn env<T: std::str::FromStr>(k: &str, d: T) -> T {
    std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
}

/// One direction of the bottleneck: packets wait in a byte-bounded FIFO
/// (tail drop), leave at `rate` bytes/s, and arrive `delay` later.
struct Pipe {
    queue: VecDeque<(Instant, Vec<u8>)>,
    bytes: usize,
    limit: usize,
}

fn relay(client_side: StdUdp, server_addr: SocketAddr, rate_bps: f64, delay: Duration, limit: usize, backlog: Arc<Mutex<usize>>) {
    // Upstream (client -> server) is shaped; downstream (ACKs) is delayed only.
    let up = Arc::new(Mutex::new(Pipe { queue: VecDeque::new(), bytes: 0, limit }));
    let server_side = StdUdp::bind("127.0.0.1:0").unwrap();
    server_side.connect(server_addr).unwrap();
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let delayed_down: Arc<Mutex<VecDeque<(Instant, Vec<u8>)>>> = Arc::default();
    // client -> queue
    {
        let (s, up, ca) = (client_side.try_clone().unwrap(), up.clone(), client_addr.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = s.recv_from(&mut buf) else { continue };
                *ca.lock().unwrap() = Some(from);
                let mut p = up.lock().unwrap();
                if p.bytes + n <= p.limit {
                    p.bytes += n;
                    p.queue.push_back((Instant::now(), buf[..n].to_vec()));
                }
            }
        });
    }
    // queue -> wire at rate, then delay
    {
        let (up, ss, bl) = (up.clone(), server_side.try_clone().unwrap(), backlog.clone());
        std::thread::spawn(move || {
            let mut in_flight: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut next = Instant::now();
            loop {
                let now = Instant::now();
                while in_flight.front().is_some_and(|(t, _)| *t <= now) {
                    let (_, p) = in_flight.pop_front().unwrap();
                    let _ = ss.send(&p);
                }
                if now >= next {
                    let mut p = up.lock().unwrap();
                    if let Some((_, pkt)) = p.queue.pop_front() {
                        p.bytes -= pkt.len();
                        next = now + Duration::from_secs_f64(pkt.len() as f64 / rate_bps);
                        in_flight.push_back((now + delay, pkt));
                    }
                    *bl.lock().unwrap() = p.bytes;
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        });
    }
    // server -> client (ACKs): delay only
    {
        let (ss, dd) = (server_side.try_clone().unwrap(), delayed_down.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                if let Ok(n) = ss.recv(&mut buf) {
                    dd.lock().unwrap().push_back((Instant::now() + delay, buf[..n].to_vec()));
                }
            }
        });
    }
    std::thread::spawn(move || loop {
        let now = Instant::now();
        let mut dd = delayed_down.lock().unwrap();
        while dd.front().is_some_and(|(t, _)| *t <= now) {
            let (_, p) = dd.pop_front().unwrap();
            if let Some(ca) = *client_addr.lock().unwrap() {
                let _ = client_side.send_to(&p, ca);
            }
        }
        drop(dd);
        std::thread::sleep(Duration::from_micros(200));
    });
}

#[derive(Debug)]
struct SkipVerify;
impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn transport(cc: &str) -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    let f: Arc<dyn quinn_proto::congestion::ControllerFactory + Send + Sync> = match cc {
        "bbr" => Arc::new(quinn_proto::congestion::BbrConfig::default()),
        "newreno" => Arc::new(quinn_proto::congestion::NewRenoConfig::default()),
        _ => Arc::new(quinn_proto::congestion::CubicConfig::default()),
    };
    tc.congestion_controller_factory(f);
    tc.stream_receive_window(quinn::VarInt::from_u32(16 << 20));
    tc.receive_window(quinn::VarInt::from_u32(32 << 20));
    tc.send_window(16 << 20);
    Arc::new(tc)
}

#[tokio::main]
async fn main() {
    let cc: String = env("CC", "bbr".to_string());
    let rate_kbit: f64 = env("RATE", 1000.0);
    let delay = Duration::from_millis(env("DELAY", 50));
    let queue: usize = env("QUEUE", 256 * 1024);
    let secs: u64 = env("SECS", 30);
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert = rcgen::generate_simple_self_signed(vec!["repro".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut server_cfg = quinn::ServerConfig::with_single_cert(vec![cert_der], key.into()).unwrap();
    server_cfg.transport_config(transport(&cc));
    let server = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();

    let relay_sock = StdUdp::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay_sock.local_addr().unwrap();
    let backlog = Arc::new(Mutex::new(0usize));
    relay(relay_sock, server_addr, rate_kbit * 1000.0 / 8.0, delay, queue, backlog.clone());

    tokio::spawn(async move {
        while let Some(inc) = server.accept().await {
            tokio::spawn(async move {
                let conn = inc.await.unwrap();
                while let Ok(mut r) = conn.accept_uni().await {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(Some(_)) = r.read(&mut buf).await {}
                }
            });
        }
    });

    let crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify))
        .with_no_client_auth();
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap()));
    client_cfg.transport_config(transport(&cc));
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_cfg);
    let conn = client.connect(relay_addr, "repro").unwrap().await.unwrap();
    let c2 = conn.clone();
    tokio::spawn(async move {
        let mut s = c2.open_uni().await.unwrap();
        let chunk = vec![7u8; 64 * 1024];
        loop {
            if s.write_all(&chunk).await.is_err() {
                return;
            }
        }
    });
    println!("cc={cc} rate={rate_kbit}kbit delay={}ms each way queue={queue}B", delay.as_millis());
    let bdp = (rate_kbit * 1000.0 / 8.0 * 2.0 * delay.as_secs_f64()) as u64;
    println!("path BDP {bdp} B");
    let mut last_acked = 0u64;
    for t in 1..=secs {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let st = conn.stats();
        let acked = st.udp_tx.bytes;
        println!(
            "t={t:>3}s cwnd={:>9} rtt={:>6}ms sent/s={:>8} lost={} backlog={}B",
            st.path.cwnd,
            st.path.rtt.as_millis(),
            acked - last_acked,
            st.path.lost_packets,
            *backlog.lock().unwrap()
        );
        last_acked = acked;
    }
}
