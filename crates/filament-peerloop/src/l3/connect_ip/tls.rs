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

/// The listener's key file in the config directory: an Ed25519 key made once, so the pin a client
/// holds survives a restart. It signs this listener's TLS handshake and is no one's identity.
pub const KEY_FILE: &str = "connect-ip-tls.pk8";

/// The listener's PKCS#8 key: read from `dir`, or made and written there (owner-only) the first time.
pub fn load_or_create_key_blocking(dir: &std::path::Path) -> Result<Vec<u8>> {
    let path = dir.join(KEY_FILE);
    if let Ok(k) = std::fs::read(&path) {
        return Ok(k);
    }
    let der = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).context("listener key")?.serialize_der();
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let mut f = std::fs::OpenOptions::new();
    f.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut f, 0o600);
    match f.open(&path) {
        Ok(mut f) => std::io::Write::write_all(&mut f, &der).with_context(|| format!("write {}", path.display()))?,
        // Another start made it first: use theirs.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return std::fs::read(&path).with_context(|| format!("read {}", path.display())),
        Err(e) => return Err(e).with_context(|| format!("create {}", path.display())),
    }
    Ok(der)
}

/// The SHA-256 of a listener key's public half (SPKI DER): what a client pins.
pub fn pin_of(pkcs8: &[u8]) -> Result<[u8; 32]> {
    let kp = rcgen::KeyPair::try_from(pkcs8).context("listener key")?;
    let mut pin = [0u8; 32];
    pin.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, &kp.public_key_der()).as_ref());
    Ok(pin)
}

/// A listener's TLS config from its key, and its pin ([`pin_of`]).
pub fn server_config(pkcs8: &[u8]) -> Result<(quinn::ServerConfig, [u8; 32])> {
    let provider = Arc::new(filament_signal::hybrid_kx::peer_provider());
    let kp = rcgen::KeyPair::try_from(pkcs8).context("listener key")?;
    let cert = rcgen::CertificateParams::new(vec!["connect-ip".into()])?.self_signed(&kp).context("listener certificate")?;
    let pin = pin_of(pkcs8)?;
    let mut crypto = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyEd25519Client(provider)))
        .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())))?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(crypto).context("quic server config")?;
    Ok((quinn::ServerConfig::with_crypto(Arc::new(qsc)), pin))
}
