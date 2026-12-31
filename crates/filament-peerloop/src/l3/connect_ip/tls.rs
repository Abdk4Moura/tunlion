//! The TLS half of a CONNECT-IP listener: ALPN `h3`, TLS 1.3 with the hybrid post-quantum group
//! as the only key exchange (owner decision, design doc 15), and a client certificate asked for
//! and proved but not trusted. The handshake proves the client holds the key of the certificate it
//! sent; who that key is and what it may do is the engine's answer ([`super::server::Host::reach`]).
//!
//! Which socket this config serves is the caller's; it is not the direct listener's config
//! (`filament-direct/3` and `filament-pair/1` are frozen and untouched).

use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

/// The ALPN of HTTP/3.
pub const ALPN: &[u8] = b"h3";

#[derive(Debug)]
struct AnyEd25519Client(Arc<CryptoProvider>);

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

/// A listener's TLS config and the SHA-256 of its certificate's public key, which a client pins.
/// The key is fresh and per process: nothing here is an identity.
pub fn server_config() -> Result<(quinn::ServerConfig, [u8; 32])> {
    let provider = Arc::new(filament_signal::hybrid_kx::peer_provider());
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).context("listener key")?;
    let cert = rcgen::CertificateParams::new(vec!["connect-ip".into()])?.self_signed(&kp).context("listener certificate")?;
    let mut pin = [0u8; 32];
    pin.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &kp.public_key_der()).as_ref());
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyEd25519Client(provider)))
        .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())))?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(crypto).context("quic server config")?;
    Ok((quinn::ServerConfig::with_crypto(Arc::new(qsc)), pin))
}
