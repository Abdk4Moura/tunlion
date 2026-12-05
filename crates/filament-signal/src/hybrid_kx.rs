//! The hybrid key exchange every tunlion TLS and QUIC config uses:
//! X25519MLKEM768 (TLS named group 0x11EC, draft-ietf-tls-ecdhe-mlkem).
//!
//! The shared secret is the ML-KEM-768 secret followed by the X25519 secret,
//! so it stays secret while EITHER component holds. Shares on the wire:
//!
//! * client: ML-KEM-768 encapsulation key (1184 bytes) || X25519 (32 bytes)
//! * server: ML-KEM-768 ciphertext (1088 bytes) || X25519 (32 bytes)
//!
//! X25519 is ring's, through rustls. ML-KEM-768 is `libcrux-ml-kem` (pure
//! Rust), always its `portable` instantiation, which its formal verification
//! (hax, F*) covers on every target: the crate's default entry points pick
//! NEON on aarch64 at run time, which that claim does not cover. One
//! encapsulation or decapsulation per handshake, so speed is not a factor.
//!
//! Two providers, one per kind of peer:
//!
//! * [`peer_provider`]: between tunlion peers (direct QUIC, LAN, the pairing
//!   carrier). Offers and accepts ONLY X25519MLKEM768, TLS 1.3 only. A peer
//!   that cannot do it fails the handshake; see [`is_kx_refusal`].
//! * [`server_provider`]: towards tunlion's hosted servers (signaling, the
//!   HTTPS API, TURN over TLS). Offers X25519MLKEM768 first and keeps the
//!   classical groups after it, because a TLS-inspecting proxy in the path may
//!   not speak the hybrid group.

use libcrux_ml_kem::mlkem768;
use ring::rand::SecureRandom;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerIncompatible, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize;

/// The hybrid group's TLS name.
pub const HYBRID_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// X25519MLKEM768 as a rustls key exchange group.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid;

const X25519_LEN: usize = 32;
const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const DK_LEN: usize = 2400;
const SS_LEN: usize = 32;

/// The tunlion-to-tunlion provider: ring, with X25519MLKEM768 as the ONLY key
/// exchange group. Pair it with TLS 1.3 only ([`PEER_VERSIONS`]).
pub fn peer_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![X25519MLKEM768],
        ..rustls::crypto::ring::default_provider()
    }
}

/// The protocol versions for [`peer_provider`]: the hybrid group exists only
/// in TLS 1.3 (and QUIC is TLS 1.3 regardless).
pub static PEER_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The provider for tunlion's hosted servers: X25519MLKEM768 first, then
/// ring's classical groups. The ClientHello carries both a hybrid and an
/// X25519 key share, so a server without the hybrid group completes without
/// a retry round trip.
pub fn server_provider() -> CryptoProvider {
    let mut p = rustls::crypto::ring::default_provider();
    p.kx_groups.insert(0, X25519MLKEM768);
    p
}

/// A short label for a negotiated group, the way `tunlion doctor` prints it.
pub fn group_label(g: NamedGroup) -> String {
    match g {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768 (hybrid)".into(),
        NamedGroup::X25519 => "X25519".into(),
        NamedGroup::secp256r1 => "P-256".into(),
        NamedGroup::secp384r1 => "P-384".into(),
        other => format!("{other:?}"),
    }
}

/// Is `e` the handshake failing because the two ends share no key exchange
/// group? Between tunlion peers that means the other end does not offer
/// X25519MLKEM768. Seen locally as `NoKxGroupsInCommon`; seen from the far
/// side as a `handshake_failure` alert.
pub fn is_kx_refusal(e: &Error) -> bool {
    matches!(
        e,
        Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon)
            | Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
    )
}

/// What a person sees when a peer link is refused for that reason.
pub const KX_REFUSAL_LINE: &str = "the peer does not offer the X25519MLKEM768 key exchange; \
both ends must run a tunlion build with hybrid key exchange";

#[derive(Debug)]
struct Hybrid;

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(b)
}

/// The secret is ML-KEM's first, then X25519's (the draft's order).
fn combine(mlkem: &[u8], x25519: &[u8]) -> SharedSecret {
    let mut both = Vec::with_capacity(mlkem.len() + x25519.len());
    both.extend_from_slice(mlkem);
    both.extend_from_slice(x25519);
    let secret = SharedSecret::from(&both[..]);
    both.zeroize();
    secret
}

const INVALID_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

impl SupportedKxGroup for Hybrid {
    /// Client side: a fresh ML-KEM key pair and a fresh X25519 share.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let mut seed = random::<64>()?;
        let pair = mlkem768::portable::generate_key_pair(seed);
        seed.zeroize();
        let (dk, ek) = pair.into_parts();
        let mut share = Vec::with_capacity(EK_LEN + X25519_LEN);
        share.extend_from_slice(ek.as_slice());
        share.extend_from_slice(classical.pub_key());
        Ok(Box::new(Active { classical, dk: dk.into(), share }))
    }

    /// Server side: encapsulate to the client's key and answer with the
    /// ciphertext and a fresh X25519 share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != EK_LEN + X25519_LEN {
            return Err(INVALID_SHARE);
        }
        let (ek, x) = client_share.split_at(EK_LEN);
        let ek = mlkem768::MlKem768PublicKey::try_from(ek).map_err(|_| INVALID_SHARE)?;
        // FIPS 203 input check before encapsulating.
        if !mlkem768::portable::validate_public_key(&ek) {
            return Err(INVALID_SHARE);
        }
        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(x)?;
        let mut coins = random::<32>()?;
        let (ct, mut ss) = mlkem768::portable::encapsulate(&ek, coins);
        coins.zeroize();
        let mut share = Vec::with_capacity(CT_LEN + X25519_LEN);
        share.extend_from_slice(ct.as_slice());
        share.extend_from_slice(&cl.pub_key);
        let secret = combine(&ss, cl.secret.secret_bytes());
        ss.zeroize();
        Ok(CompletedKeyExchange { group: HYBRID_GROUP, pub_key: share, secret })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        HYBRID_GROUP
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// Wiping is best effort: libcrux's key types are not zeroized on drop, and
/// the seeds and the private key pass through it by value, so copies this
/// code cannot reach may remain on the stack.
struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    /// The ML-KEM decapsulation key, kept as raw bytes so it can be wiped.
    dk: [u8; DK_LEN],
    share: Vec<u8>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.dk.zeroize();
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != CT_LEN + X25519_LEN {
            return Err(INVALID_SHARE);
        }
        let (ct, x) = server_share.split_at(CT_LEN);
        let ct = mlkem768::MlKem768Ciphertext::try_from(ct).map_err(|_| INVALID_SHARE)?;
        let mut me = self;
        let dk = mlkem768::MlKem768PrivateKey::from(&me.dk);
        let mut ss: [u8; SS_LEN] = mlkem768::portable::decapsulate(&dk, &ct);
        let mut dk: [u8; DK_LEN] = dk.into();
        dk.zeroize();
        me.dk.zeroize();
        let classical = std::mem::replace(&mut me.classical, Box::new(Spent));
        let cl = classical.complete(x);
        let secret = cl.map(|cl| combine(&ss, cl.secret_bytes()));
        ss.zeroize();
        secret
    }

    /// The classical half, so rustls also sends a plain X25519 share and a
    /// server without the hybrid group needs no retry. Used only where
    /// X25519 is also in the provider's list ([`server_provider`]); the peer
    /// provider lists the hybrid group alone, so rustls never sends it there.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let mut me = self;
        let classical = std::mem::replace(&mut me.classical, Box::new(Spent));
        classical.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        HYBRID_GROUP
    }
}

/// What is left in `Active` after its classical half was consumed; never used.
struct Spent;

impl ActiveKeyExchange for Spent {
    fn complete(self: Box<Self>, _: &[u8]) -> Result<SharedSecret, Error> {
        Err(Error::General("key exchange already completed".into()))
    }
    fn pub_key(&self) -> &[u8] {
        &[]
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[cfg(test)]
#[path = "hybrid_kx_tests.rs"]
mod tests;
