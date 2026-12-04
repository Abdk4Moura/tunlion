//! In-memory TLS 1.3 handshakes over the hybrid group: which group each pair
//! of providers negotiates, and which pairs are refused.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme};

use super::*;

/// Certificates are not what is under test here.
#[derive(Debug)]
struct AnyCert;

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn classical() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
        ..rustls::crypto::ring::default_provider()
    }
}

fn client(p: CryptoProvider) -> ClientConnection {
    let cfg = ClientConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(PEER_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap()
}

fn server(p: CryptoProvider) -> ServerConnection {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der());
    let cfg = ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(PEER_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key.into())
        .unwrap();
    ServerConnection::new(Arc::new(cfg)).unwrap()
}

/// Shuttle records until both ends finish or one fails. Returns each end's
/// error, if any, and how many client flights were sent (2 = no retry).
fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> (Option<Error>, Option<Error>, usize) {
    let (mut ce, mut se, mut flights) = (None, None, 0);
    for _ in 0..10 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            flights += 1;
            let mut rd = &buf[..];
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
            }
            if let Err(e) = s.process_new_packets() {
                se = Some(e);
            }
        }
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            let mut rd = &buf[..];
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
            }
            if let Err(e) = c.process_new_packets() {
                ce = Some(e);
            }
        }
        if se.is_some() || ce.is_some() || (!c.is_handshaking() && !s.is_handshaking()) {
            break;
        }
    }
    (ce, se, flights)
}

fn negotiated(c: &ClientConnection, s: &ServerConnection) -> (NamedGroup, NamedGroup) {
    (
        c.negotiated_key_exchange_group().unwrap().name(),
        s.negotiated_key_exchange_group().unwrap().name(),
    )
}

#[test]
fn two_peers_negotiate_the_hybrid_group() {
    let (mut c, mut s) = (client(peer_provider()), server(peer_provider()));
    let (ce, se, _) = handshake(&mut c, &mut s);
    assert!(ce.is_none() && se.is_none(), "{ce:?} {se:?}");
    assert_eq!(negotiated(&c, &s), (HYBRID_GROUP, HYBRID_GROUP));
    assert_eq!(u16::from(HYBRID_GROUP), 0x11ec);
    // Both ends derived the same keys: the exporters agree.
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.export_keying_material(&mut a, b"t", None).unwrap();
    s.export_keying_material(&mut b, b"t", None).unwrap();
    assert_eq!(a, b);
}

#[test]
fn a_classical_client_is_refused_by_a_peer() {
    let (mut c, mut s) = (client(classical()), server(peer_provider()));
    let (ce, se, _) = handshake(&mut c, &mut s);
    let se = se.expect("the peer must refuse an X25519-only client");
    assert!(is_kx_refusal(&se), "{se:?}");
    assert!(is_kx_refusal(&ce.expect("the client sees the refusal")));
    assert!(c.is_handshaking() && s.is_handshaking());
}

#[test]
fn a_peer_refuses_a_classical_server() {
    let (mut c, mut s) = (client(peer_provider()), server(classical()));
    let (ce, se, _) = handshake(&mut c, &mut s);
    assert!(is_kx_refusal(&se.expect("no common group")));
    assert!(is_kx_refusal(&ce.expect("the peer sees the refusal")));
}

#[test]
fn the_server_provider_prefers_hybrid() {
    let (mut c, mut s) = (client(server_provider()), server(peer_provider()));
    let (ce, se, flights) = handshake(&mut c, &mut s);
    assert!(ce.is_none() && se.is_none(), "{ce:?} {se:?}");
    assert_eq!(negotiated(&c, &s), (HYBRID_GROUP, HYBRID_GROUP));
    assert_eq!(flights, 2);
    assert_eq!(server_provider().kx_groups[0].name(), HYBRID_GROUP);
}

#[test]
fn the_server_provider_falls_back_to_x25519_without_a_retry() {
    let (mut c, mut s) = (client(server_provider()), server(classical()));
    let (ce, se, flights) = handshake(&mut c, &mut s);
    assert!(ce.is_none() && se.is_none(), "{ce:?} {se:?}");
    assert_eq!(negotiated(&c, &s), (NamedGroup::X25519, NamedGroup::X25519));
    // ClientHello then Finished: the X25519 share rode along, no HelloRetryRequest.
    assert_eq!(flights, 2);
}

#[test]
fn the_peer_provider_offers_nothing_else() {
    let p = peer_provider();
    assert_eq!(p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>(), [HYBRID_GROUP]);
    assert_eq!(PEER_VERSIONS.len(), 1);
    assert_eq!(PEER_VERSIONS[0].version, ProtocolVersion::TLSv1_3);
}

#[test]
fn malformed_shares_are_rejected() {
    // Wrong lengths, both directions.
    assert!(X25519MLKEM768.start_and_complete(&[0u8; EK_LEN]).is_err());
    let kx = X25519MLKEM768.start().unwrap();
    assert_eq!(kx.pub_key().len(), EK_LEN + X25519_LEN);
    assert!(kx.complete(&[0u8; CT_LEN]).is_err());
    // An encapsulation key whose coefficients are not reduced mod q fails the
    // FIPS 203 check instead of being encapsulated to.
    let mut bad = X25519MLKEM768.start().unwrap().pub_key().to_vec();
    bad[..EK_LEN - 32].fill(0xff);
    assert!(matches!(X25519MLKEM768.start_and_complete(&bad), Err(e) if e == INVALID_SHARE));
}

#[test]
fn both_halves_feed_the_secret() {
    // Client and server agree, and the secret is 32 bytes of ML-KEM then 32 of
    // X25519: changing either half of the server share changes or breaks it.
    let kx = X25519MLKEM768.start().unwrap();
    let share = kx.pub_key().to_vec();
    let done = X25519MLKEM768.start_and_complete(&share).unwrap();
    assert_eq!(done.secret.secret_bytes().len(), 64);
    assert_eq!(done.pub_key.len(), CT_LEN + X25519_LEN);
    let ours = kx.complete(&done.pub_key).unwrap();
    assert_eq!(ours.secret_bytes(), done.secret.secret_bytes());

    // Flip one ciphertext byte: ML-KEM implicit rejection yields a different
    // first half; the X25519 half is unchanged.
    let kx = X25519MLKEM768.start().unwrap();
    let done = X25519MLKEM768.start_and_complete(kx.pub_key()).unwrap();
    let mut tampered = done.pub_key.clone();
    tampered[0] ^= 1;
    let got = kx.complete(&tampered).unwrap();
    assert_ne!(got.secret_bytes()[..32], done.secret.secret_bytes()[..32]);
    assert_eq!(got.secret_bytes()[32..], done.secret.secret_bytes()[32..]);
}
