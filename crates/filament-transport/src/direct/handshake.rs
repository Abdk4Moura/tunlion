//! The QUIC endpoint setup and the pair-secret handshake: TLS configs that
//! give an encrypted pipe, and the keying-material MAC that authenticates it.

use super::*;

// =============================================================== TLS configs ==

/// Client verifier that accepts ANY server cert. This is SAFE here and ONLY
/// here: authentication does NOT come from the PKI, it comes from the
/// keying-material MAC bound to the pair secret (below). A wrong/forged cert
/// still produces a valid encrypted pipe, but the post-handshake MAC fails
/// unless the peer holds the secret. We deliberately skip CA validation.
#[derive(Debug)]
pub(super) struct AcceptAnyCert(pub(super) Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Explicit provider, we never rely on a process-default crypto provider
/// (webrtc + reqwest both pull rustls into the tree; the default is ambiguous).
/// Peer links offer and accept ONLY the hybrid X25519MLKEM768 group, over TLS
/// 1.3: a peer that cannot do it fails the handshake (see `kx_refusal`).
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(filament_signal::hybrid_kx::peer_provider())
}

/// The key exchange group this QUIC connection negotiated, read from rustls.
/// `None` before the handshake completes. Call it on an ESTABLISHED
/// connection only: quinn's accessor behind the feature `expect`s the group,
/// and a server between a HelloRetryRequest and the client's retry has
/// handshake data but no completed group yet, so `Connecting::handshake_data`
/// (or anything else that asks mid-handshake) could panic.
pub fn negotiated_group(conn: &quinn::Connection) -> Option<rustls::NamedGroup> {
    let data = conn.handshake_data()?;
    let data = data.downcast::<quinn::crypto::rustls::HandshakeData>().ok()?;
    Some(data.negotiated_key_exchange_group)
}

/// Is this failed QUIC handshake the two ends sharing no key exchange group,
/// that is, a peer without the hybrid group? Locally rustls reports
/// `NoKxGroupsInCommon`; the far end's refusal arrives as a TLS
/// `handshake_failure` alert carried in a QUIC CONNECTION_CLOSE (crypto
/// error 0x100 + 40).
pub fn kx_refusal(e: &quinn::ConnectionError) -> bool {
    let handshake_failure = u64::from(quinn::TransportErrorCode::crypto(40));
    match e {
        quinn::ConnectionError::TransportError(t) => u64::from(t.code) == handshake_failure,
        quinn::ConnectionError::ConnectionClosed(c) => u64::from(c.error_code) == handshake_failure,
        _ => false,
    }
}

/// Is this failed QUIC handshake the two ends offering no direct protocol in
/// common, that is, a peer of another build (`ALPN`, one protocol, no
/// compatibility)? Locally rustls reports `NoApplicationProtocol`; the far
/// end's refusal arrives as a TLS `no_application_protocol` alert carried in
/// a QUIC CONNECTION_CLOSE (crypto error 0x100 + 120).
pub fn version_refusal(e: &quinn::ConnectionError) -> bool {
    let no_application_protocol = u64::from(quinn::TransportErrorCode::crypto(120));
    match e {
        quinn::ConnectionError::TransportError(t) => u64::from(t.code) == no_application_protocol,
        quinn::ConnectionError::ConnectionClosed(c) => u64::from(c.error_code) == no_application_protocol,
        _ => false,
    }
}


/// Why a failed QUIC handshake was a refusal, as (gate marker, the sentence
/// said to the person), or None when it was not one. The one decision
/// `handshake_error` rests on. Pure.
pub(crate) fn handshake_refusal(e: &quinn::ConnectionError) -> Option<(&'static str, &'static str)> {
    if kx_refusal(e) {
        Some(("DIRECT-KX-REFUSED", filament_signal::hybrid_kx::KX_REFUSAL_LINE))
    } else if version_refusal(e) {
        Some(("DIRECT-VERSION-REFUSED", VERSION_REFUSAL_LINE))
    } else {
        None
    }
}

/// A failed QUIC handshake that was a refusal (`handshake_refusal`), typed so
/// a race can hold the sentence as the peer's refusal (`RefusalSlot`).
#[derive(Debug)]
pub struct HandshakeRefused {
    pub marker: &'static str,
    pub line: &'static str,
    pub what: String,
}

impl std::fmt::Display for HandshakeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}: {}", self.marker, self.what, self.line)
    }
}

impl std::error::Error for HandshakeRefused {}

/// The error for a failed QUIC handshake. A refusal (`handshake_refusal`: no
/// key exchange group or no direct protocol in common) is a
/// `HandshakeRefused` carrying its marker for the gates; anything else keeps
/// its context. A key exchange refusal is said to the person here (at most
/// once every 30 s: a race dials every candidate, and each one fails the same
/// way). A version refusal is not: nothing here knows which device or which
/// version, so the daemon says it by name and both versions
/// (`protocol::version_refusal_line`) when it holds the refusal.
pub(crate) fn handshake_error(e: quinn::ConnectionError, what: &str) -> anyhow::Error {
    let Some((marker, line)) = handshake_refusal(&e) else {
        return anyhow::Error::new(e).context(what.to_string());
    };
    static LAST_SAID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = now_ms().max(1);
    let last = LAST_SAID.load(std::sync::atomic::Ordering::Relaxed);
    if marker != "DIRECT-VERSION-REFUSED"
        && (last == 0 || now.saturating_sub(last) >= 30_000)
        && LAST_SAID.compare_exchange(last, now, std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed).is_ok() {
        crate::hooks::say(&format!("tunlion: a direct link was refused: {line}"));
    }
    crate::hooks::trace(&format!("tunlion: {marker} ({what}: {e})"));
    anyhow::Error::new(HandshakeRefused { marker, line, what: what.to_string() })
}

/// rung-2 reuses these QUIC configs verbatim, same ALPN, same accept-any-cert +
/// keying-material auth, only the underlying socket differs (a punched one).
/// Keep idle direct-QUIC links alive across NAT UDP-mapping timeouts. Residential
/// NAT drops an idle UDP mapping in ~30-120s, but CONTAINER/relay paths (e.g. a
/// Coder workspace behind DERP) evict far faster, observed ~10s: a warm link gone
/// idle for ten seconds is already dead, yet quinn (and is_alive) only notice it
/// at max_idle_timeout, so warm-reuse grabs the zombie and the next ssh/pty hangs.
/// A 7s keepalive sits UNDER that ~10s window, so the mapping is refreshed before
/// it dies (the link stays genuinely alive across idle gaps); max_idle_timeout
/// (must exceed 2x the keepalive) then closes a TRULY dead peer in ~21s so
/// teardown and warm-link liveness checks see it instead of hanging on a zombie.
/// The largest IP packet the overlay carries (the TUN MTU): IPv6's minimum
/// link MTU, so every link can carry it on every path IPv6 runs on.
pub const L3_MTU: u16 = 1280;

/// What quinn takes from a 1-RTT packet's UDP payload around one DATAGRAM
/// frame, at most: short header (1) + destination connection ID (8, quinn's
/// default length) + packet number (4, the bound quinn reserves) + AEAD tag
/// (16) + DATAGRAM frame type and length (1 + 8). quinn's
/// `max_datagram_size` is `current_mtu - 38` with these.
pub const DATAGRAM_OVERHEAD: u16 = 38;

/// The UDP payload a link starts at: the size at which its first datagram
/// already carries an `L3_MTU` packet. quinn's default (1200) gives 1162-byte
/// datagrams, so until path MTU discovery ran, and forever on a path where it
/// does not run (a relay that refuses DONT-FRAGMENT), every full-size overlay
/// packet was dropped. 1318 bytes of UDP payload is 1366 on the wire over
/// IPv6, within every common path MTU; a path below it is found by quinn's
/// black-hole detection, which falls back to 1200 and the overlay answers
/// packets that no longer fit (peerloop `l3::too_big`).
pub const fn initial_mtu() -> u16 {
    L3_MTU + DATAGRAM_OVERHEAD
}

/// How long a direct link hears nothing from its peer before QUIC closes it
/// (the keepalive above is under a third of it).
pub const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(21);

/// The per-stream flow-control window, both ways: how much data a direct
/// link's sender may have unacknowledged before its writes block. The sim
/// models its writes on it (`sim::net`).
pub const STREAM_WINDOW: u32 = 16_777_216;

/// The RTT a connection assumes before it has measured one (quinn's default,
/// set here so [`release_bound`] reads the same value).
pub const INITIAL_RTT: std::time::Duration = std::time::Duration::from_millis(333);

/// The largest delay the peer may hold an acknowledgement for (quinn's
/// default `max_ack_delay`), part of the probe timeout in the data space.
const MAX_ACK_DELAY: std::time::Duration = std::time::Duration::from_millis(25);

/// How long a dropped link's transport is held before it is closed, so a
/// last frame written to it is delivered (QUIC has no flush on close).
pub const DROP_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// How long after a link's connection ends its endpoint's UDP socket may
/// still be open, `since_race` after the race that made it.
///
/// RFC 9000 10.2: a closed connection stays in its closing or draining state
/// for three probe timeouts. The link's connection drains from the close at
/// the PTO of its measured RTT (quinn: smoothed RTT plus four RTT variances,
/// the variance at its initial half of the RTT, plus the peer's ack delay),
/// after the grace a dropped link's transport is held for. The race's losing
/// connections on the same endpoint were closed when the race ended with no
/// RTT measured, so they drain at the PTO of the initial RTT, counted from the
/// race; quinn takes the PTO of the connection's highest packet space, which
/// adds the ack delay once it reached the data space.
pub fn release_bound(link_rtt: std::time::Duration, since_race: std::time::Duration) -> std::time::Duration {
    let granularity = std::time::Duration::from_millis(1);
    let pto_data = link_rtt + (link_rtt * 2).max(granularity) + MAX_ACK_DELAY;
    let pto_unmeasured = INITIAL_RTT + (INITIAL_RTT * 2).max(granularity) + MAX_ACK_DELAY;
    (DROP_CLOSE_GRACE + pto_data * 3).max((pto_unmeasured * 3).saturating_sub(since_race))
}

fn direct_transport_config() -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    tc.initial_mtu(initial_mtu());
    tc.initial_rtt(INITIAL_RTT);
    tc.keep_alive_interval(Some(std::time::Duration::from_secs(7)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(IDLE_TIMEOUT) {
        tc.max_idle_timeout(Some(idle));
    }
    // 2 Gbps × 1 ms RTT = ~250 KB BDP. Raise all windows well above that so
    // the pipe stays full and the congestion controller can probe beyond the
    // initial slow-start cwnd. 16 MB each is generous both ways.
    tc.stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW));
    tc.receive_window(quinn::VarInt::from_u32(33_554_432));
    tc.send_window(u64::from(STREAM_WINDOW));
    // Congestion control: CUBIC. quinn 0.11's BBR pins the window of a link
    // that carries the L3 overlay at about its initial window (15 KB): measured
    // on a 20 ms path, the window stayed at 14,981 bytes for a whole transfer
    // while datagrams queued behind it, 5.6 Mbit/s against 1.3 Gbit/s for
    // kernel WireGuard on the same rig; with CUBIC the window grew to tens of
    // MB and the queue stayed empty. The likely mechanism: its bandwidth filter
    // takes samples only while the sender is not application-limited, a
    // tunnel's sender is application-limited most of the time, and with no
    // estimate `get_target_cwnd` returns the initial window. Not yet confirmed
    // inside quinn; to be reported upstream with this repro, and BBR revisited
    // on a fixed quinn.
    tc.congestion_controller_factory(congestion_controller());
    // L3 data plane: enable QUIC unreliable DATAGRAMs (the serve_tun path rides
    // these, not the reliable streams L2 uses, to avoid TCP-over-TCP meltdown).
    // A 1 MiB receive ring absorbs bursts; advertising it lets the peer send to us.
    tc.datagram_receive_buffer_size(Some(1024 * 1024));
    tc.datagram_send_buffer_size(1024 * 1024);
    Arc::new(tc)
}

/// The link's congestion controller: CUBIC (see `direct_transport_config`).
/// A `test-hooks` build takes `TUNLION_TEST_QUIC_CC=bbr|newreno|cubic`, so the
/// slow-link gate can measure the controllers against one bottleneck; never a
/// product knob.
fn congestion_controller() -> Arc<dyn quinn_proto::congestion::ControllerFactory + Send + Sync> {
    #[cfg(feature = "test-hooks")]
    match std::env::var("TUNLION_TEST_QUIC_CC").as_deref() {
        Ok("bbr") => return Arc::new(quinn_proto::congestion::BbrConfig::default()),
        Ok("newreno") => return Arc::new(quinn_proto::congestion::NewRenoConfig::default()),
        _ => {}
    }
    Arc::new(quinn_proto::congestion::CubicConfig::default())
}

pub(super) fn server_config_with_alpn(alpn: &[&[u8]]) -> Result<quinn::ServerConfig> {
    let ck = rcgen::generate_simple_self_signed(vec!["filament-direct".to_string()])
        .context("self-signed cert")?;
    let cert_der = CertificateDer::from(ck.cert.der().clone());
    let key_der = PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der());

    let mut crypto = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(filament_signal::hybrid_kx::PEER_VERSIONS)
        .context("server tls versions")?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .context("server single cert")?;
    crypto.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();

    let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .context("quic server config")?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(qsc));
    sc.transport_config(direct_transport_config());
    Ok(sc)
}

/// A direct link's listener: the one direct ALPN. A dialer that offers
/// another (an older build) fails the handshake (`version_refusal`).
pub fn server_config() -> Result<quinn::ServerConfig> {
    server_config_with_alpn(&[ALPN])
}

/// The LAN listener accepts the direct ALPN (`server_config`) and the pairing
/// carrier. Only the LAN adapter ever uses this config.
pub(crate) fn server_config_lan() -> Result<quinn::ServerConfig> {
    server_config_with_alpn(&[ALPN, PAIR_ALPN])
}

pub(super) fn client_config_with_alpn(alpn: &[&[u8]]) -> Result<quinn::ClientConfig> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(filament_signal::hybrid_kx::PEER_VERSIONS)
        .context("client tls versions")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider())))
        .with_no_client_auth();
    crypto.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();

    let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .context("quic client config")?;
    let mut cc = quinn::ClientConfig::new(Arc::new(qcc));
    cc.transport_config(direct_transport_config());
    Ok(cc)
}

/// A direct link's dialer: offers the one direct ALPN. A listener that
/// accepts another (an older build) fails the handshake (`version_refusal`).
pub fn client_config() -> Result<quinn::ClientConfig> {
    client_config_with_alpn(&[ALPN])
}

/// Client config for the pairing carrier only: a pairing dial never offers
/// the direct ALPN, so it can never be answered by a direct-only listener.
pub(crate) fn pair_client_config() -> Result<quinn::ClientConfig> {
    client_config_with_alpn(&[PAIR_ALPN])
}

/// Bind a quinn endpoint on an EPHEMERAL UDP port that BOTH accepts and dials
/// (simultaneous-open over one socket). Returns the endpoint and its port.
/// Uses socket2 for large SO_RCVBUF/SO_SNDBUF to reduce UDP packet loss at
/// high throughput (the default ~208KB kernel buffer overflows at ~1.2 Gbps).
///
/// TESTS THAT REACH FOR THIS MUST BOUND EVERY AWAIT -- see the note at the top of
/// the test module below. An unbounded await in a test does not fail, it HANGS,
/// and a hang has no verdict at all: no failing test name, no count, just a job
/// that times out and reads as infrastructure.
///
/// In a daemon (its context runs a direct listener, `direct::listener`) the
/// endpoint is the listener's: every attempt dials from the one fixed port
/// and advertises it, and the attempt claims the inbound connection its peer
/// makes there: under `secret`, from device `peer` to this device `me`
/// (uids; `peer` may be named when the race starts). Elsewhere (a one-shot
/// command) the attempt binds its own.
pub fn bind_endpoint_with_context(
    context: &crate::TransportContext,
    secret: &str,
    me: &str,
    peer: Option<&str>,
) -> Result<AttemptEndpoint> {
    #[cfg(feature = "sim")]
    if let Some(backend) = context.direct_backend() {
        let port = backend.bind_port()?;
        return Ok(AttemptEndpoint { endpoint: BoundEndpoint::Sim { port }, port, inbound: None });
    }
    let (ep, port, inbound) = match super::listener::live(context) {
        Some(l) => (l.endpoint().clone(), l.port().port, Some(l.expect(secret, me, peer))),
        None => {
            let (ep, port) = bind_endpoint()?;
            (ep, port, None)
        }
    };
    #[cfg(not(feature = "sim"))]
    let endpoint = ep;
    #[cfg(feature = "sim")]
    let endpoint = BoundEndpoint::Real(ep);
    Ok(AttemptEndpoint { endpoint, port, inbound })
}

/// The socket buffers a link's UDP socket asks for, each way.
const UDP_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Give a link's UDP socket `want` bytes of kernel buffer each way, and the
/// size it really got.
///
/// `SO_RCVBUF` never fails for being too large: Linux silently caps it at
/// `net.core.rmem_max` (212992 by default, so 416 KiB once doubled). The
/// 8 MiB this asked for was therefore 416 KiB on every default host, and a
/// burst of a tunneled TCP window overflowed it: at 20 ms RTT the receiver's
/// UDP `RcvbufErrors` matched the link's lost packets, run for run, and every
/// one was an inner retransmit. A daemon that holds CAP_NET_ADMIN (the kernel
/// overlay needs it) may exceed the cap with `SO_RCVBUFFORCE`; one that does
/// not keeps the capped size, and says so once.
pub(crate) fn size_udp_buffers(sock: &socket2::Socket, want: usize) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let v = libc::c_int::try_from(want).unwrap_or(libc::c_int::MAX);
        for opt in [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE] {
            // SAFETY: a valid fd and a c_int option value of the right size.
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    &v as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    // The plain request applies where the forced one did not (no privilege,
    // another OS); it never lowers a forced size below `want`.
    if sock.recv_buffer_size().unwrap_or(0) < want {
        sock.set_recv_buffer_size(want).context("set SO_RCVBUF")?;
    }
    if sock.send_buffer_size().unwrap_or(0) < want {
        sock.set_send_buffer_size(want).context("set SO_SNDBUF")?;
    }
    let got = sock.recv_buffer_size().unwrap_or(0);
    if got < want {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            crate::hooks::trace(&format!(
                "tunlion: UDP receive buffer is {got} bytes, under the {want} asked for (net.core.rmem_max caps it without CAP_NET_ADMIN); a fast link may drop bursts"
            ));
        });
    }
    Ok(())
}

pub fn bind_endpoint() -> Result<(Endpoint, u16)> {
    bind_endpoint_on(0)
}

/// [`bind_endpoint`] on `port` (0 = any): the daemon's direct listener binds
/// the port `direct::port` decides through here.
pub(crate) fn bind_endpoint_on(port: u16) -> Result<(Endpoint, u16)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .context("socket2 UDP socket")?;
    size_udp_buffers(&sock, UDP_BUFFER_BYTES)?;
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port));
    sock.bind(&addr.into()).with_context(|| format!("bind UDP {port}"))?;
    let port = sock.local_addr().context("sock local addr")?.as_socket().unwrap().port();
    let ep = counted_endpoint(sock.into(), Some(server_config()?))?;
    Ok((ep, port))
}

/// The one way a direct QUIC endpoint gets its UDP socket: `socket`, already
/// bound, carries the census token (`live::SocketToken`) for exactly its life,
/// and the endpoint dials with the direct client config.
pub fn counted_endpoint(socket: std::net::UdpSocket, server: Option<quinn::ServerConfig>) -> Result<Endpoint> {
    socket.set_nonblocking(true).context("set nonblocking")?;
    let underlay = crate::underlay::bind_underlay(&socket);
    let port = socket.local_addr().context("socket local addr")?.port();
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow::anyhow!("no async runtime found"))?;
    let counted = Arc::new(CountedSocket {
        _underlay: underlay,
        inner: runtime.wrap_udp_socket(socket)?,
        _token: crate::live::SocketToken::new(port),
    });
    let mut ep = Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), server, counted, runtime)?;
    ep.set_default_client_config(client_config()?);
    Ok(ep)
}

/// A direct endpoint's UDP socket with its census token: the token drops with
/// the socket, once the endpoint and every connection on it have let go.
#[derive(Debug)]
struct CountedSocket {
    /// Before `inner`: dropped before the socket can close.
    _underlay: crate::underlay::UnderlayToken,
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    _token: crate::live::SocketToken,
}

impl quinn::AsyncUdpSocket for CountedSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

// ====================================================== authenticated handshake

/// 32-byte RFC-5705 exporter value, the session-unique channel binding. A
/// MITM relay terminating TLS on each leg gets a DIFFERENT value, so the MAC it
/// would have to forward cannot validate against its own peer's binding.
pub(crate) fn keying_material(conn: &quinn::Connection) -> Result<[u8; 32]> {
    keying_material_label(conn, KEYING_MATERIAL_LABEL)
}

fn keying_material_label(conn: &quinn::Connection, label: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label, b"")
        .map_err(|e| anyhow!("export_keying_material failed: {e:?}"))?;
    Ok(out)
}

/// The pairing session's channel binding. Role separation happens in the
/// caller: both ends add `|host` or `|joiner` to the hex of this value, so a
/// confirmation cannot be reflected onto the other role.
pub(crate) fn pairing_keying_material(conn: &quinn::Connection) -> Result<[u8; 32]> {
    keying_material_label(conn, PAIR_KEYING_MATERIAL_LABEL)
}

/// Auth tag: HMAC(transport_key, keying_material || who). `who` direction-tags
/// the tag so each side's tag differs and neither can be reflected back.
pub(crate) fn auth_tag(tkey: &[u8; 32], km: &[u8; 32], who: &str) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + 16);
    msg.extend_from_slice(km);
    msg.push(b'|');
    msg.extend_from_slice(who.as_bytes());
    hmac_sha256_raw(tkey, &msg)
}

/// Who a signaled direct link is between, as both ends name each other: the
/// dialer's install uid and the acceptor's. Each end knows both (its own, and
/// the peer's from the roster the role election already reads), so the tags
/// of a race bind the connection to that pair of devices: a dial from a
/// sibling that holds the same secret (the fleet secret) never verifies as
/// another sibling's.
///
/// `nonces` is (the dialer's attempt nonce, the acceptor's), each from its
/// transport-offer, when both offers carried one: it binds the connection to
/// that pair of attempts, so a connection from an earlier attempt of either
/// end never authenticates for a later one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkIds<'a> {
    pub dialer: &'a str,
    pub acceptor: &'a str,
    pub nonces: Option<(&'a str, &'a str)>,
}

/// [`auth_tag`] bound to the two devices of the link: HMAC(transport_key,
/// keying_material || "|" || who || "|" || len16(dialer) || dialer ||
/// len16(acceptor) || acceptor), followed, when the link's attempts carry
/// nonces, by "|n|" || len16(dialer_nonce) || dialer_nonce ||
/// len16(acceptor_nonce) || acceptor_nonce. Pure.
pub(crate) fn auth_tag_bound(tkey: &[u8; 32], km: &[u8; 32], who: &str, ids: LinkIds<'_>) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + 16 + ids.dialer.len() + ids.acceptor.len() + 5);
    msg.extend_from_slice(km);
    msg.push(b'|');
    msg.extend_from_slice(who.as_bytes());
    msg.push(b'|');
    let mut put = |v: &str, msg: &mut Vec<u8>| {
        let len = u16::try_from(v.len()).unwrap_or(u16::MAX);
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(&v.as_bytes()[..usize::from(len)]);
    };
    put(ids.dialer, &mut msg);
    put(ids.acceptor, &mut msg);
    if let Some((d, a)) = ids.nonces {
        msg.extend_from_slice(b"|n|");
        put(d, &mut msg);
        put(a, &mut msg);
    }
    hmac_sha256_raw(tkey, &msg)
}

/// The tag `who` sends: bound to the link's devices when `ids` names them.
fn tag_for(tkey: &[u8; 32], km: &[u8; 32], who: &str, ids: Option<LinkIds<'_>>) -> [u8; 32] {
    match ids {
        Some(ids) => auth_tag_bound(tkey, km, who, ids),
        None => auth_tag(tkey, km, who),
    }
}

/// Run the mutual confirm-MAC over a fresh bidirectional QUIC stream BEFORE any
/// transfer byte. Both sides SEND their tag and VERIFY the peer's; mismatch ⇒
/// reject. `is_dialer` only decides the two direction tags (so dialer-tag and
/// acceptor-tag are distinct and can't be reflected). On success the stream is
/// returned for reuse as the control/data stream.
pub(crate) async fn authenticate(
    conn: &quinn::Connection,
    tkey: &[u8; 32],
    is_dialer: bool,
) -> Result<(SendStream, RecvStream)> {
    authenticate_bound(conn, tkey, is_dialer, None).await
}

/// [`authenticate`], with the tags bound to the link's two devices when
/// `ids` names them (every signaled direct race does, `LinkIds`).
pub(crate) async fn authenticate_bound(
    conn: &quinn::Connection,
    tkey: &[u8; 32],
    is_dialer: bool,
    ids: Option<LinkIds<'_>>,
) -> Result<(SendStream, RecvStream)> {
    let km = keying_material(conn)?;
    let (my_who, their_who) = if is_dialer { ("dialer", "acceptor") } else { ("acceptor", "dialer") };
    let my_tag = tag_for(tkey, &km, my_who, ids);
    let their_expected = tag_for(tkey, &km, their_who, ids);

    // Dialer opens the auth stream; acceptor accepts it. Deterministic so the
    // two sides never both wait.
    let (mut send, mut recv) = if is_dialer {
        conn.open_bi().await.context("open auth stream")?
    } else {
        conn.accept_bi().await.context("accept auth stream")?
    };

    // Exchange tags. 32-byte fixed frame each way; no length prefix needed.
    send.write_all(&my_tag).await.context("write auth tag")?;
    let mut peer_tag = [0u8; 32];
    recv.read_exact(&mut peer_tag).await.context("read auth tag")?;

    if !ct_eq(&peer_tag, &their_expected) {
        // Don't leak which byte differed; the log marker is for the gates.
        bail!("DIRECT-AUTH-FAIL: pair-secret MAC mismatch, rejecting peer");
    }
    Ok((send, recv))
}

