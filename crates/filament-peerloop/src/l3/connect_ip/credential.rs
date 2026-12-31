//! The client's side of an enrolment: the key and certificate a standard CONNECT-IP client presents.
//! Making them decides nothing; who the key is, and what it may do, is the owner's `ClientEnrol`
//! and the engine's answer.

use anyhow::{Context, Result};

/// A new client's key and the self-signed certificate over it.
pub struct Credential {
    /// The client's Ed25519 public key: what the owner enrols and the listener reads from the handshake.
    pub key: [u8; 32],
    pub cert_pem: String,
    pub key_pem: String,
}

pub fn new_client(name: &str) -> Result<Credential> {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).context("client key")?;
    let cert = rcgen::CertificateParams::new(vec![name.to_string()])
        .context("client certificate name")?
        .self_signed(&kp)
        .context("client certificate")?;
    Ok(Credential {
        key: kp.public_key_raw().try_into().map_err(|_| anyhow::anyhow!("ed25519 key length"))?,
        cert_pem: cert.pem(),
        key_pem: kp.serialize_pem(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l3::connect_ip::server::client_key;

    /// The key the owner enrols is the key the listener reads from the certificate.
    #[test]
    fn the_enrolled_key_is_the_key_the_listener_reads_from_the_certificate() {
        let c = new_client("laptop").unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(c.cert_pem.as_bytes()).unwrap();
        assert_eq!(client_key(&pem.contents), Some(c.key));
        assert!(c.key_pem.contains("PRIVATE KEY"));
    }
}
