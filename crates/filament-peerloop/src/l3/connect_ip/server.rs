//! The CONNECT-IP session: one enrolled client over HTTP/3, attached to the L3 plane as a peer.
//!
//! Nothing here decides access. Whether a key is a client, and what it may reach, is
//! [`Host::reach`] (the engine, through [`super::view::reachable`]). Every packet the client sends
//! reaches the TUN only through the same gate as an overlay peer's (`Gate::inbound`, called by the
//! L3 datagram pump), because the session is attached as a [`Transport`] (`ClientLink`) with the
//! client's key as the peer's device key. The listener (which socket, which TLS config) is the
//! caller's: [`serve`] takes a `quinn::Incoming`.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use filament_transport::net::Transport;
use h3::ext::Protocol;
use h3_datagram::datagram_handler::HandleDatagramsExt;
use rustls::pki_types::CertificateDer;
use tokio::sync::{mpsc, watch};
use tunlion_access::Prefix;

use super::{capsule, view};

/// A client's key: the Ed25519 key of its certificate.
pub type ClientKey = [u8; 32];

/// What the daemon gives the server. Implemented once, over the access store and the L3 plane.
#[async_trait]
pub trait Host: Send + Sync + 'static {
    /// The engine's answer: `None` when `client` is not an enrolled client inside the mesh, else
    /// the prefixes it may reach through this device ([`view::reachable`]).
    fn reach(&self, client: &ClientKey) -> Option<Vec<Prefix>>;
    /// The address this device answers on, advertised to the client as its own.
    fn own_addr(&self) -> IpAddr;
    /// The name the owner enrolled the client under: what the clients list shows.
    fn name(&self, client: &ClientKey) -> String;
    /// The address the client is assigned (derived from its key).
    fn assigned(&self, client: &ClientKey) -> IpAddr;
    /// Counts of access facts changing: the session asks `reach` again on each change, and ends when
    /// the client is no longer enrolled.
    fn changes(&self) -> watch::Receiver<u64>;
    /// Put the client on the L3 plane as a peer: route its address to `link`, and let the gate
    /// admit its packets (with the client's key as the peer's device key).
    async fn attach(&self, pid: &str, client: &ClientKey, name: &str, assigned: IpAddr, link: Arc<dyn Transport>);
    /// Take it off again.
    async fn detach(&self, pid: &str);
}

/// The Ed25519 key of a client certificate, or `None` for any other key type.
pub fn client_key(der: &[u8]) -> Option<ClientKey> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let spki = cert.public_key();
    (spki.algorithm.algorithm.to_id_string() == "1.3.101.112").then_some(())?;
    spki.subject_public_key.data.as_ref().try_into().ok()
}

/// The peer id the L3 plane knows one session of a client by. Per session, so that when a client
/// reconnects the old session's detach removes only what the old session attached.
pub fn pid_of(client: &ClientKey, session: usize) -> String {
    format!("connect-ip:{}:{session}", client.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// The live session of each client key: a new one takes the place of the old, which is closed (a
/// client that lost its network reconnects before the old connection times out).
#[derive(Default)]
pub struct Sessions(Mutex<std::collections::HashMap<ClientKey, quinn::Connection>>);

impl Sessions {
    fn take_place(&self, key: ClientKey, conn: &quinn::Connection) {
        let old = self.0.lock().unwrap_or_else(|p| p.into_inner()).insert(key, conn.clone());
        if let Some(old) = old {
            old.close(1u32.into(), b"replaced by a newer session");
        }
    }
    /// Leave, unless a newer session already holds the place.
    fn leave(&self, key: &ClientKey, conn: &quinn::Connection) {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if m.get(key).is_some_and(|c| c.stable_id() == conn.stable_id()) {
            m.remove(key);
        }
    }
}

/// A capsule the server will read from a client. The ones it understands (an address request) are
/// a few dozen bytes; a longer one ends the session.
const MAX_CAPSULE: usize = 64 * 1024;
/// Replies waiting for a client that is not reading them; past this the session ends.
const REPLY_QUEUE: usize = 16;
/// The largest header section an unauthenticated peer may send in a request.
const MAX_HEADERS: u64 = 16 * 1024;

/// Datagrams from the client waiting for the L3 pump; past this the oldest-first rule is "drop the
/// newest", as a full UDP socket would.
const INBOUND_QUEUE: usize = 8192;

type Conn = h3_quinn::Connection;
type Dg = h3_datagram::datagram_handler::DatagramSender<
    <Conn as h3_datagram::quic_traits::DatagramConnectionExt<Bytes>>::SendDatagramHandler,
    Bytes,
>;
type Rd = h3_datagram::datagram_handler::DatagramReader<
    <Conn as h3_datagram::quic_traits::DatagramConnectionExt<Bytes>>::RecvDatagramHandler,
>;

/// The session as a datagram transport: what the L3 pump reads and writes. Control and file
/// frames do not exist on it.
struct ClientLink {
    inbound: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    sender: Mutex<Dg>,
    conn: quinn::Connection,
    dead: AtomicBool,
    dropped: AtomicU64,
}

#[async_trait]
impl Transport for ClientLink {
    async fn send_control(&self, _: &serde_json::Value) -> Result<()> {
        bail!("a CONNECT-IP client carries IP packets only")
    }
    async fn send_frame(&self, _: u32, _: u64, _: &[u8]) -> Result<()> {
        bail!("a CONNECT-IP client carries IP packets only")
    }
    async fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn max_payload(&self) -> usize {
        self.max_datagram_size().unwrap_or(0)
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn supports_datagrams(&self) -> bool {
        true
    }
    fn is_alive(&self) -> bool {
        !self.dead.load(Ordering::Relaxed) && self.conn.close_reason().is_none()
    }
    fn is_dead(&self) -> bool {
        !self.is_alive()
    }
    fn force_close(&self) {
        self.conn.close(0u32.into(), b"");
    }
    fn max_datagram_size(&self) -> Option<usize> {
        // The quarter-sized stream id and the context id take their bytes from the datagram.
        self.conn.max_datagram_size().map(|m| m.saturating_sub(1 + 8))
    }
    /// Context id 0 (an IP packet), then the packet.
    fn send_datagram(&self, packet: &[u8]) -> Result<()> {
        let mut out = Vec::with_capacity(packet.len() + 1);
        out.push(0u8);
        out.extend_from_slice(packet);
        self.sender.lock().unwrap_or_else(|p| p.into_inner()).send_datagram(Bytes::from(out)).map_err(|e| anyhow!("{e}"))
    }
    async fn recv_datagram(&self) -> Result<Bytes> {
        self.inbound.lock().await.recv().await.ok_or_else(|| anyhow!("the CONNECT-IP session ended"))
    }
    fn datagram_report(&self) -> Option<serde_json::Value> {
        Some(serde_json::json!({ "queue_dropped": self.dropped.load(Ordering::Relaxed) }))
    }
}

/// Serve one incoming connection to its end. Refuses (and says why on the wire) anything that is
/// not a CONNECT-IP request from an enrolled client; one session per connection.
pub async fn serve(incoming: quinn::Incoming, host: Arc<dyn Host>, sessions: Arc<Sessions>) -> Result<()> {
    let conn = incoming.await?;
    // Subscribed before the engine is asked, so a change in between is seen (the session acts on it).
    let changes = host.changes();
    // Whose connection this is is decided once, from the handshake, before any HTTP/3 state exists:
    // a key that is no client of this mesh gets a closed connection, not a server to talk to.
    let key = conn
        .peer_identity()
        .and_then(|i| i.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|c| c.first().and_then(|c| client_key(c)));
    let Some((key, first_reach)) = key.and_then(|k| host.reach(&k).map(|r| (k, r))) else {
        conn.close(0x0100u32.into(), b"not an enrolled client");
        return Ok(());
    };
    let mut reach = Some(first_reach);
    let mut h3c: h3::server::Connection<Conn, Bytes> = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_field_section_size(MAX_HEADERS)
        .build(Conn::new(conn.clone()))
        .await?;
    let mut reader = Some(h3c.get_datagram_reader());
    while let Some(resolver) = h3c.accept().await? {
        let (req, mut stream) = resolver.resolve_request().await?;
        let is_ip = req.method() == http::Method::CONNECT && req.extensions().get::<Protocol>() == Some(&Protocol::CONNECT_IP);
        let (Some(first), true, true) = (reach.take_if(|_| is_ip && reader.is_some()), is_ip, reader.is_some()) else {
            let status = if !is_ip { 400 } else { 409 };
            let started = reader.is_none();
            stream.send_response(http::Response::builder().status(status).body(())?).await?;
            stream.finish().await?;
            if !started {
                // Nothing was asked of us that a client does: do not keep the connection.
                conn.close(0x0100u32.into(), b"a CONNECT-IP request is expected");
                return Ok(());
            }
            continue;
        };
        let sid = stream.id();
        let sender = h3c.get_datagram_sender(sid);
        let reader = reader.take().expect("checked above");
        sessions.take_place(key, &conn);
        let (host2, conn2, sessions2, changes2) = (host.clone(), conn.clone(), sessions.clone(), changes.clone());
        tokio::spawn(async move {
            let _ = session(host2, conn2.clone(), key, first, changes2, stream, reader, sender, sid).await;
            sessions2.leave(&key, &conn2);
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn session(
    host: Arc<dyn Host>,
    conn: quinn::Connection,
    key: ClientKey,
    mut reach: Vec<Prefix>,
    mut changes: watch::Receiver<u64>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    mut reader: Rd,
    sender: Dg,
    sid: h3::quic::StreamId,
) -> Result<()> {
    stream.send_response(http::Response::builder().status(200).header("capsule-protocol", "?1").body(())?).await?;
    let (own, assigned) = (host.own_addr(), host.assigned(&key));
    let advert = |reach: &[Prefix]| Bytes::from(capsule::route_advertisement(&view::ranges(own, reach)));
    let assign = |list: &[capsule::Assigned]| Bytes::from(capsule::address_assign(list));
    stream.send_data(assign(&[capsule::Assigned { request_id: 0, addr: assigned, prefix_len: 128 }])).await?;
    stream.send_data(advert(&reach)).await?;
    let (mut send, mut recv) = stream.split();

    let (tx, rx) = mpsc::channel::<Bytes>(INBOUND_QUEUE);
    let conn2 = conn.clone();
    let link = Arc::new(ClientLink {
        inbound: tokio::sync::Mutex::new(rx),
        sender: Mutex::new(sender),
        conn: conn2,
        dead: AtomicBool::new(false),
        dropped: AtomicU64::new(0),
    });
    let pid = pid_of(&key, conn.stable_id());
    host.attach(&pid, &key, &host.name(&key), assigned, link.clone()).await;

    // Datagrams from the client: context 0 is an IP packet and goes to the pump, which asks the gate.
    let link2 = link.clone();
    let dg = async move {
        loop {
            let d = reader.read_datagram().await?;
            if d.stream_id() != sid {
                continue;
            }
            let payload = d.into_payload();
            let Some((0, n)) = capsule::get_varint(payload.chunk()) else { continue };
            if tx.try_send(Bytes::copy_from_slice(&payload.chunk()[n..])).is_err() {
                link2.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    // Capsules from the client: an address request is answered with the derived address.
    let (ctx, mut crx) = mpsc::channel::<Bytes>(REPLY_QUEUE);
    let ctx2 = ctx.clone();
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
                    ctx2.try_send(assign(&out)).map_err(|_| anyhow!("the client is not reading its replies"))?;
                }
                buf.drain(..used);
            }
            // What is left is one capsule not yet whole: its declared length is the client's to claim.
            if buf.len() > MAX_CAPSULE {
                bail!("a capsule over {MAX_CAPSULE} bytes");
            }
        }
        anyhow::Ok(())
    };
    // The engine's answer is asked again on every change: the advertisement follows it, and the
    // session ends when the client is no longer enrolled.
    let host2 = host.clone();
    let follow = async move {
        while changes.changed().await.is_ok() {
            match host2.reach(&key) {
                None => return anyhow::Ok(()),
                Some(now) if now != reach => {
                    reach = now;
                    ctx.try_send(advert(&reach)).map_err(|_| anyhow!("the client is not reading its replies"))?;
                }
                Some(_) => {}
            }
        }
        anyhow::Ok(())
    };
    let wr = async move {
        while let Some(c) = crx.recv().await {
            send.send_data(c).await?;
        }
        anyhow::Ok(())
    };
    let r = tokio::select! { r = dg => r, r = rd => r, r = wr => r, r = follow => r };
    link.dead.store(true, Ordering::Relaxed);
    host.detach(&pid).await;
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use std::time::Duration;

    /// A host with one enrolled client key and a fixed reach; it keeps the attached link.
    struct Fake {
        enrolled: ClientKey,
        on: AtomicBool,
        link: tokio::sync::Mutex<Option<Arc<dyn Transport>>>,
        attached: tokio::sync::Notify,
        detached: tokio::sync::Notify,
        tx: watch::Sender<u64>,
        /// The pids attached and detached, in order.
        pids: Mutex<(Vec<String>, Vec<String>)>,
    }

    #[async_trait]
    impl Host for Fake {
        fn reach(&self, c: &ClientKey) -> Option<Vec<Prefix>> {
            (*c == self.enrolled && self.on.load(Ordering::Relaxed)).then(|| vec!["192.168.1.0/24".parse().unwrap()])
        }
        fn own_addr(&self) -> IpAddr {
            "fd00::1".parse().unwrap()
        }
        fn name(&self, _: &ClientKey) -> String {
            "laptop".into()
        }
        fn assigned(&self, _: &ClientKey) -> IpAddr {
            "fd00::2".parse().unwrap()
        }
        fn changes(&self) -> watch::Receiver<u64> {
            self.tx.subscribe()
        }
        async fn attach(&self, pid: &str, _: &ClientKey, _: &str, _: IpAddr, link: Arc<dyn Transport>) {
            self.pids.lock().unwrap().0.push(pid.to_string());
            *self.link.lock().await = Some(link);
            self.attached.notify_one();
        }
        async fn detach(&self, pid: &str) {
            self.pids.lock().unwrap().1.push(pid.to_string());
            self.detached.notify_one();
        }
    }

    #[derive(Debug)]
    struct AnyServer(Arc<rustls::crypto::CryptoProvider>);
    impl ServerCertVerifier for AnyServer {
        fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    /// A client with a fresh Ed25519 key; returns the endpoint config and the key.
    fn client() -> (quinn::ClientConfig, ClientKey) {
        client_with(Arc::new(filament_signal::hybrid_kx::peer_provider()))
    }

    fn client_with(provider: Arc<rustls::crypto::CryptoProvider>) -> (quinn::ClientConfig, ClientKey) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["client".into()]).unwrap().self_signed(&kp).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
            .with_client_auth_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())))
            .unwrap();
        tls.alpn_protocols = vec![super::super::tls::ALPN.to_vec()];
        let cc = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap()));
        (cc, kp.public_key_raw().try_into().unwrap())
    }

    async fn request(cc: quinn::ClientConfig, to: std::net::SocketAddr) -> (u16, Option<Vec<u8>>, quinn::Connection, h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>) {
        let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = ep.connect_with(cc, to, "connect-ip").unwrap().await.unwrap();
        let (mut driver, mut send_req): (h3::client::Connection<Conn, Bytes>, _) =
            h3::client::builder().enable_extended_connect(true).enable_datagram(true).build(Conn::new(conn.clone())).await.unwrap();
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        let req = http::Request::builder().method(http::Method::CONNECT).uri("https://proxy/vpn").extension(Protocol::CONNECT_IP).body(()).unwrap();
        let mut stream = send_req.send_request(req).await.unwrap();
        let status = stream.recv_response().await.unwrap().status().as_u16();
        let mut buf = Vec::new();
        if status == 200 {
            // ADDRESS_ASSIGN then ROUTE_ADVERTISEMENT arrive as capsules on the stream.
            while capsule::next_capsule(&buf).map(|(_, _, n)| n).and_then(|n| capsule::next_capsule(&buf[n..])).is_none() {
                let mut chunk = stream.recv_data().await.unwrap().unwrap();
                while chunk.has_remaining() {
                    let n = chunk.chunk().len();
                    buf.extend_from_slice(chunk.chunk());
                    chunk.advance(n);
                }
            }
        }
        std::mem::forget(send_req);
        (status, (status == 200).then_some(buf), conn, stream)
    }

    /// A listener on loopback serving `Fake`, with a client the host enrolled and one it did not.
    fn up() -> (Arc<Fake>, std::net::SocketAddr, quinn::ClientConfig, quinn::ClientConfig) {
        let (sc, _pin) = super::super::tls::server_config(&rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap().serialize_der()).unwrap();
        let ep = quinn::Endpoint::server(sc, "127.0.0.1:0".parse().unwrap()).unwrap();
        let to = ep.local_addr().unwrap();
        let (cc_in, key_in) = client();
        let (cc_out, _) = client();
        let (tx, _) = watch::channel(0);
        let host = Arc::new(Fake { enrolled: key_in, on: AtomicBool::new(true), link: Default::default(), attached: Default::default(), detached: Default::default(), tx, pids: Default::default() });
        let h = host.clone();
        let sessions = Arc::new(Sessions::default());
        tokio::spawn(async move {
            while let Some(inc) = ep.accept().await {
                tokio::spawn(serve(inc, h.clone(), sessions.clone()));
            }
        });
        (host, to, cc_in, cc_out)
    }

    const BOUND: Duration = Duration::from_secs(20);

    /// A key the host has not enrolled gets its connection closed as soon as the handshake is done,
    /// before any HTTP/3 state, and is never attached; an
    /// enrolled one gets its address and the engine's routes, its datagrams reach the link the L3 pump
    /// reads, and what the link sends reaches it.
    #[tokio::test]
    async fn an_unenrolled_key_is_refused_and_an_enrolled_one_is_attached_and_carries_packets() {
        let (host, to, cc_in, cc_out) = up();
        let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = tokio::time::timeout(BOUND, ep.connect_with(cc_out, to, "connect-ip").unwrap()).await.unwrap().unwrap();
        match tokio::time::timeout(BOUND, conn.closed()).await.unwrap() {
            quinn::ConnectionError::ApplicationClosed(c) => assert_eq!(c.error_code, 0x0100u32.into(), "{c:?}"),
            other => panic!("an unenrolled key must be closed by the server, got {other:?}"),
        }
        assert!(host.link.lock().await.is_none(), "an unenrolled key is never attached");

        let (status, buf, conn, mut stream) = tokio::time::timeout(BOUND, request(cc_in, to)).await.unwrap();
        assert_eq!(status, 200);
        let buf = buf.unwrap();
        let (ty, v, n) = capsule::next_capsule(&buf).unwrap();
        assert_eq!(ty, capsule::ADDRESS_ASSIGN);
        assert_eq!(capsule::parse_address_list(v).unwrap()[0].addr, "fd00::2".parse::<IpAddr>().unwrap());
        assert_eq!(capsule::next_capsule(&buf[n..]).unwrap().0, capsule::ROUTE_ADVERTISEMENT);

        tokio::time::timeout(BOUND, host.attached.notified()).await.unwrap();
        let link = host.link.lock().await.clone().unwrap();
        // Client to device: datagram = quarter stream id, context 0, packet.
        let mut d = Vec::new();
        capsule::put_varint(&mut d, stream.id().into_inner() / 4);
        d.push(0);
        d.extend_from_slice(b"to-device");
        conn.send_datagram(Bytes::from(d)).unwrap();
        let got = tokio::time::timeout(BOUND, link.recv_datagram()).await.unwrap().unwrap();
        assert_eq!(&got[..], b"to-device");
        // Device to client.
        link.send_datagram(b"to-client").unwrap();
        let back = tokio::time::timeout(BOUND, conn.read_datagram()).await.unwrap().unwrap();
        assert!(back.ends_with(b"to-client"), "{back:?}");
        let _ = &mut stream;
    }

    /// When the engine stops answering for the client (its enrolment ended), the session ends and the
    /// client is taken off the L3 plane, without the client doing anything.
    #[tokio::test]
    async fn a_client_whose_enrolment_ends_is_detached() {
        let (host, to, cc_in, _) = up();
        let (status, ..) = tokio::time::timeout(BOUND, request(cc_in, to)).await.unwrap();
        assert_eq!(status, 200);
        tokio::time::timeout(BOUND, host.attached.notified()).await.unwrap();
        host.on.store(false, Ordering::Relaxed);
        host.tx.send_modify(|n| *n += 1);
        tokio::time::timeout(BOUND, host.detached.notified()).await.expect("detached after the engine's answer changed");
    }

    /// The same key connecting again takes the first session's place: the first connection is closed,
    /// and its detach removes only what it attached (its own peer id), not the live session.
    #[tokio::test]
    async fn a_second_session_of_a_key_replaces_the_first_and_detaches_only_itself() {
        let (host, to, cc_in, _) = up();
        let (status, _, first, _s1) = tokio::time::timeout(BOUND, request(cc_in.clone(), to)).await.unwrap();
        assert_eq!(status, 200);
        tokio::time::timeout(BOUND, host.attached.notified()).await.unwrap();
        let (status, _, _second, _s2) = tokio::time::timeout(BOUND, request(cc_in, to)).await.unwrap();
        assert_eq!(status, 200);
        match tokio::time::timeout(BOUND, first.closed()).await.unwrap() {
            quinn::ConnectionError::ApplicationClosed(c) => assert_eq!(c.error_code, 1u32.into()),
            other => panic!("the first session is closed, got {other:?}"),
        }
        tokio::time::timeout(BOUND, host.detached.notified()).await.expect("the first session is detached");
        let (attached, gone) = host.pids.lock().unwrap().clone();
        assert_eq!(attached.len(), 2);
        assert_ne!(attached[0], attached[1], "a peer id per session");
        assert_eq!(gone, [attached[0].clone()], "only the first session detaches");
    }

    /// A client that declares a huge capsule and keeps sending is cut off: the server does not buffer
    /// without bound.
    #[tokio::test]
    async fn a_capsule_longer_than_the_limit_ends_the_session() {
        let (host, to, cc_in, _) = up();
        let (status, _, _conn, mut stream) = tokio::time::timeout(BOUND, request(cc_in, to)).await.unwrap();
        assert_eq!(status, 200);
        tokio::time::timeout(BOUND, host.attached.notified()).await.unwrap();
        let mut c = Vec::new();
        capsule::put_varint(&mut c, capsule::ADDRESS_REQUEST);
        capsule::put_varint(&mut c, 10_000_000);
        c.extend(std::iter::repeat(0u8).take(MAX_CAPSULE + 1));
        stream.send_data(Bytes::from(c)).await.unwrap();
        tokio::time::timeout(BOUND, host.detached.notified()).await.expect("an oversize capsule ends the session");
    }

    /// The key exchange is the hybrid group only (owner decision 12.3): a client that offers only
    /// classical groups cannot complete the handshake, so it never reaches the server.
    #[tokio::test]
    async fn a_classical_only_client_cannot_connect() {
        let (_host, to, ..) = up();
        let (cc, _) = client_with(Arc::new(rustls::crypto::ring::default_provider()));
        let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let r = tokio::time::timeout(BOUND, ep.connect_with(cc, to, "connect-ip").unwrap()).await.unwrap();
        assert!(r.is_err(), "a classical-only handshake must fail");
    }

    /// A request whose header section is over the limit never starts a session: the server announces
    /// its limit, and a request over it is refused (by the client library or the server, either way no
    /// session and no attach).
    #[tokio::test]
    async fn a_request_with_an_oversize_header_section_starts_no_session() {
        let (host, to, cc_in, _) = up();
        let ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = tokio::time::timeout(BOUND, ep.connect_with(cc_in, to, "connect-ip").unwrap()).await.unwrap().unwrap();
        let (mut driver, mut send_req): (h3::client::Connection<Conn, Bytes>, _) =
            h3::client::builder().enable_extended_connect(true).enable_datagram(true).build(Conn::new(conn.clone())).await.unwrap();
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://proxy/vpn")
            .extension(Protocol::CONNECT_IP)
            .header("x-pad", "a".repeat(2 * MAX_HEADERS as usize))
            .body(())
            .unwrap();
        let outcome = tokio::time::timeout(BOUND, async {
            match send_req.send_request(req).await {
                Err(_) => true,
                Ok(mut st) => st.recv_response().await.is_err(),
            }
        })
        .await
        .expect("bounded");
        assert!(outcome, "an oversize header section must not get a response");
        assert!(host.link.lock().await.is_none(), "and attaches nothing");
    }
}
