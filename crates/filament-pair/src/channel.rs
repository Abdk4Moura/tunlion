//! The link key exchange above a WebRTC DataChannel, and the sealing of every
//! message after it.
//!
//! A DataChannel is protected by DTLS 1.2 with a classical key exchange, and
//! the CLI's DTLS stack cannot be steered to a hybrid group. So before a link
//! carries anything else, both ends run an ML-KEM-768 exchange over the open
//! channel and seal every later message with keys derived from it:
//!
//!   offerer (the side that created the channel)  -> offer:  magic, version, ek
//!   answerer                                     -> answer: magic, version, ct
//!
//!   transcript = SHA-256 over length-prefixed fields:
//!                label, KEM name, offerer's DTLS fingerprint,
//!                answerer's DTLS fingerprint, ek, ct
//!   keys       = HKDF-SHA256(salt = transcript, ikm = ss_mlkem),
//!                one ChaCha20-Poly1305 key per direction
//!   sealed     = counter (u64 BE) || AEAD(nonce = 0^32 || counter, kind || body)
//!
//! The DTLS key exchange still runs under this, so the link is hybrid: a
//! recording opens only with both the classical and the ML-KEM secret.
//!
//! Authentication: the transcript hash is the link's `binding`. Every MAC that
//! proves who is on a link (the pinned-secret proof, the pairing confirmation,
//! the access and fleet bindings) is computed over [`link_identity`], which
//! carries the binding after each DTLS fingerprint. A key exchange that was
//! not the one both ends ran therefore fails those proofs.
//!
//! Counters must rise but may skip: a write abandoned after sealing leaves a
//! gap. So this layer alone does not detect a deleted message; the ordered,
//! reliable channel under it (SCTP inside DTLS) does. It protects what is
//! read, not whether every message arrived.
//!
//! One application channel per connection, keyed once. A separately
//! negotiated heartbeat lane uses directional MAC keys derived under
//! independent HKDF labels, without sharing the application counters.
//!
//! Further derived keys come from
//! the same HKDF (salt = binding, ikm = ss_mlkem) with their own info labels,
//! never from the two direction keys. `tunlion-channel-kex-v1 wireguard-psk`
//! is reserved for a WireGuard preshared key bound to a link keyed here; a
//! direct QUIC link exports its own with the TLS exporter label
//! `tunlion-wg-psk-v1`.
//!
//! No compatibility: a first message that is not an offer (or an answer) is a
//! peer without this exchange, and the link is refused.
//!
//! Functional core only. The CLI transport (filament-transport `net.rs`) and
//! the browser (through the wasm module) drive it.

use crate::{OsRngCompat, KEM_CIPHERTEXT_LEN, KEM_DK_LEN, KEM_KEY_LEN};
use zeroize::{Zeroize, Zeroizing};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::RngCore;
use sha2_pake::{Digest, Sha256};

// PROTOCOL LITERALS: frozen once shipped.
const LABEL: &[u8] = b"tunlion-channel-kex-v1";
const KEM_NAME: &[u8] = b"ML-KEM-768";
const INFO_OFFERER: &[u8] = b"tunlion-channel-kex-v1 offerer to answerer";
const INFO_ANSWERER: &[u8] = b"tunlion-channel-kex-v1 answerer to offerer";
const INFO_BEAT_OFFERER: &[u8] = b"tunlion-heartbeat-v1 offerer to answerer";
const INFO_BEAT_ANSWERER: &[u8] = b"tunlion-heartbeat-v1 answerer to offerer";
const MAGIC: [u8; 4] = *b"TLKX";
/// The version of the exchange. No compatibility: any other is refused.
/// 2 since 2026-12-24 (owner decision): the link protocol of a build with
/// the direct data lane (`filament-direct/2`). A build of version 1 linked
/// over WebRTC as well as it did over direct QUIC, and the owner retired
/// links between the two builds on every path; the key schedule is unchanged.
pub const VERSION: u8 = 2;
const OFFER: u8 = 1;
const ANSWER: u8 = 2;
const HEADER: usize = 6;

/// Length of the offerer's first message.
pub const OFFER_LEN: usize = HEADER + KEM_KEY_LEN;
/// Length of the answerer's first message.
pub const ANSWER_LEN: usize = HEADER + KEM_CIPHERTEXT_LEN;
const COUNTER: usize = 8;
const TAG: usize = 16;
/// Bytes a sealed message adds to its body: counter, kind, tag.
pub const SEAL_OVERHEAD: usize = COUNTER + 1 + TAG;

/// What a person sees when a link is refused because the exchange did not run.
pub const REFUSAL_LINE: &str =
    "the other device runs a tunlion version without the ML-KEM-768 link key exchange; update both devices";

/// Why the exchange or a sealed message was refused. Every one ends the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// The peer's first message was not this exchange: a peer without it.
    NotKeyExchange,
    /// The peer runs another version of the exchange.
    Version(u8),
    /// A key exchange message of the wrong type, length or content.
    Malformed,
    /// A sealed message did not authenticate, or repeated an earlier counter.
    Unsealed,
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChannelError::NotKeyExchange => f.write_str(REFUSAL_LINE),
            ChannelError::Version(v) => write!(
                f,
                "the other device runs version {v} of the link key exchange, this one runs {VERSION}; update both devices"
            ),
            ChannelError::Malformed => f.write_str("the link key exchange message was malformed"),
            ChannelError::Unsealed => f.write_str("a link message failed authentication"),
        }
    }
}

impl std::error::Error for ChannelError {}

/// What a sealed message carries: the text and binary messages a DataChannel
/// carried before this layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A control message (UTF-8 JSON).
    Control,
    /// A data frame: `[u32 BE sid][u64 BE offset][payload]`.
    Frame,
}

impl Kind {
    fn byte(self) -> u8 {
        match self {
            Kind::Control => 0,
            Kind::Frame => 1,
        }
    }
    fn from_byte(b: u8) -> Option<Kind> {
        match b {
            0 => Some(Kind::Control),
            1 => Some(Kind::Frame),
            _ => None,
        }
    }
}

/// The offerer's half: holds the decapsulation key until the answer arrives.
pub struct Offerer {
    ek: Vec<u8>,
    dk: Box<[u8; KEM_DK_LEN]>,
}

impl Drop for Offerer {
    fn drop(&mut self) {
        self.dk[..].zeroize();
    }
}

impl Offerer {
    /// A fresh key pair from the OS CSPRNG, and the offer to send.
    pub fn start() -> (Offerer, Vec<u8>) {
        let mut seed = [0u8; 64];
        OsRngCompat.fill_bytes(&mut seed);
        let out = Self::from_seed(seed);
        seed.zeroize();
        out
    }

    /// Test and vector seam: the key pair from a fixed 64-byte seed.
    pub fn from_seed(seed: [u8; 64]) -> (Offerer, Vec<u8>) {
        let (dk, ek) = libcrux_ml_kem::mlkem768::portable::generate_key_pair(seed).into_parts();
        let dk: [u8; KEM_DK_LEN] = dk.into();
        let ek = ek.as_slice().to_vec();
        let msg = frame(OFFER, &ek);
        (Offerer { ek, dk: Box::new(dk) }, msg)
    }

    /// Take the answer and derive the keys. `fp_offerer` and `fp_answerer` are
    /// the two DTLS fingerprints, normalised as the SDP gives them (trimmed,
    /// upper case): ours first, since we are the offerer.
    pub fn finish(self, answer: &[u8], fp_offerer: &str, fp_answerer: &str) -> Result<Keys, ChannelError> {
        let ct = parse(answer, ANSWER, KEM_CIPHERTEXT_LEN)?;
        let parsed =
            libcrux_ml_kem::mlkem768::MlKem768Ciphertext::try_from(ct).map_err(|_| ChannelError::Malformed)?;
        let dk = libcrux_ml_kem::mlkem768::MlKem768PrivateKey::from(&*self.dk);
        let mut ss = libcrux_ml_kem::mlkem768::portable::decapsulate(&dk, &parsed);
        let mut dk: [u8; KEM_DK_LEN] = dk.into();
        dk.zeroize();
        let keys = derive(&ss, &self.ek, ct, fp_offerer, fp_answerer, true);
        ss.zeroize();
        Ok(keys)
    }
}

/// The answerer's whole half: check the offer, encapsulate, derive the keys.
/// Returns the answer to send and the keys.
pub fn answer(offer: &[u8], fp_offerer: &str, fp_answerer: &str) -> Result<(Vec<u8>, Keys), ChannelError> {
    let mut coins = [0u8; 32];
    OsRngCompat.fill_bytes(&mut coins);
    let out = answer_with_coins(offer, fp_offerer, fp_answerer, coins);
    coins.zeroize();
    out
}

/// Test and vector seam: [`answer`] with fixed encapsulation coins.
pub fn answer_with_coins(
    offer: &[u8],
    fp_offerer: &str,
    fp_answerer: &str,
    coins: [u8; 32],
) -> Result<(Vec<u8>, Keys), ChannelError> {
    let ek = parse(offer, OFFER, KEM_KEY_LEN)?;
    let parsed = libcrux_ml_kem::mlkem768::MlKem768PublicKey::try_from(ek).map_err(|_| ChannelError::Malformed)?;
    // FIPS 203 input check: an unreduced key is refused, not encapsulated to.
    if !libcrux_ml_kem::mlkem768::portable::validate_public_key(&parsed) {
        return Err(ChannelError::Malformed);
    }
    let (ct, mut ss) = libcrux_ml_kem::mlkem768::portable::encapsulate(&parsed, coins);
    let keys = derive(&ss, ek, ct.as_slice(), fp_offerer, fp_answerer, false);
    ss.zeroize();
    Ok((frame(ANSWER, ct.as_slice()), keys))
}

/// The link version a WebRTC description signal names (`link`), checked
/// before the description is applied: any other is refused as
/// `Version(theirs)`. A description without the field is from a build before
/// the field, which ran version 1. The offerer of the key exchange learns a
/// peer's version here, from either role: from the key exchange it learns
/// nothing when an old answerer closes the channel on its offer. Pure.
pub fn description_version(link: Option<u64>) -> Result<(), ChannelError> {
    match link {
        Some(v) if v == u64::from(VERSION) => Ok(()),
        Some(v) => Err(ChannelError::Version(u8::try_from(v).unwrap_or(u8::MAX))),
        None => Err(ChannelError::Version(1)),
    }
}

/// What an answerer sends an offerer of another version before it closes: an
/// answer header with no body. Every version parses the version byte before
/// the length (`parse`), so the offerer refuses it as `Version(VERSION)` and
/// says which version this end runs, instead of seeing only a closed channel.
pub fn version_reply() -> Vec<u8> {
    frame(ANSWER, &[])
}

fn frame(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEADER + body.len());
    m.extend_from_slice(&MAGIC);
    m.push(VERSION);
    m.push(ty);
    m.extend_from_slice(body);
    m
}

/// The body of an exchange message of type `ty`, or why it is refused. A
/// message without the magic is not this exchange at all.
fn parse(msg: &[u8], ty: u8, len: usize) -> Result<&[u8], ChannelError> {
    if msg.len() < MAGIC.len() || msg[..MAGIC.len()] != MAGIC {
        return Err(ChannelError::NotKeyExchange);
    }
    if msg.len() < HEADER {
        return Err(ChannelError::Malformed);
    }
    if msg[4] != VERSION {
        return Err(ChannelError::Version(msg[4]));
    }
    if msg[5] != ty || msg.len() != HEADER + len {
        return Err(ChannelError::Malformed);
    }
    Ok(&msg[HEADER..])
}

/// The transcript hash: the link's binding.
fn transcript(ek: &[u8], ct: &[u8], fp_offerer: &str, fp_answerer: &str) -> [u8; 32] {
    let mut t = Sha256::new();
    for field in [LABEL, KEM_NAME, fp_offerer.as_bytes(), fp_answerer.as_bytes(), ek, ct] {
        t.update((field.len() as u32).to_be_bytes());
        t.update(field);
    }
    t.finalize().into()
}

fn derive(ss: &[u8], ek: &[u8], ct: &[u8], fp_offerer: &str, fp_answerer: &str, offerer: bool) -> Keys {
    let binding = transcript(ek, ct, fp_offerer, fp_answerer);
    let hk = Hkdf::<Sha256>::new(Some(&binding[..]), ss);
    let mut o2a = [0u8; 32];
    let mut a2o = [0u8; 32];
    hk.expand(INFO_OFFERER, &mut o2a).expect("32 bytes is a valid HKDF length");
    hk.expand(INFO_ANSWERER, &mut a2o).expect("32 bytes is a valid HKDF length");
    let (send, recv) = if offerer { (&o2a, &a2o) } else { (&a2o, &o2a) };
    let mut beat_send = Zeroizing::new([0u8; 32]);
    let mut beat_recv = Zeroizing::new([0u8; 32]);
    let (send_info, recv_info) = if offerer {
        (INFO_BEAT_OFFERER, INFO_BEAT_ANSWERER)
    } else {
        (INFO_BEAT_ANSWERER, INFO_BEAT_OFFERER)
    };
    hk.expand(send_info, &mut beat_send[..]).expect("valid HKDF length");
    hk.expand(recv_info, &mut beat_recv[..]).expect("valid HKDF length");
    let keys = Keys {
        binding,
        sealer: Sealer { aead: ChaCha20Poly1305::new(Key::from_slice(send)), next: 0 },
        opener: Opener { aead: ChaCha20Poly1305::new(Key::from_slice(recv)), next: 0 },
        heartbeat: HeartbeatKeys { send: beat_send, recv: beat_recv },
    };
    o2a.zeroize();
    a2o.zeroize();
    keys
}

/// Both directions of a keyed link, and its binding.
pub struct Keys {
    binding: [u8; 32],
    sealer: Sealer,
    opener: Opener,
    heartbeat: HeartbeatKeys,
}

impl Keys {
    /// The transcript hash every link proof binds (see [`link_identity`]).
    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }

    /// The two directions, for a transport whose writer and reader are apart.
    pub fn split(self) -> (Sealer, Opener) {
        (self.sealer, self.opener)
    }

    pub fn split_with_heartbeat(self) -> (Sealer, Opener, HeartbeatKeys) {
        (self.sealer, self.opener, self.heartbeat)
    }
}

/// A separate directional MAC domain for unordered heartbeat frames. A
/// frame can arrive out of order; challenge expiry and replay protection
/// belong to the requester, not to the reliable channel's counter.
pub struct HeartbeatKeys {
    send: Zeroizing<[u8; 32]>,
    recv: Zeroizing<[u8; 32]>,
}

impl HeartbeatKeys {
    pub const TAG_LEN: usize = 32;

    pub fn seal(&self, frame: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.send[..]).expect("valid MAC key");
        mac.update(frame);
        let mut out = Vec::with_capacity(frame.len() + Self::TAG_LEN);
        out.extend_from_slice(frame);
        out.extend_from_slice(&mac.finalize().into_bytes());
        out
    }

    pub fn open<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let (frame, tag) = packet.split_at_checked(packet.len().checked_sub(Self::TAG_LEN)?)?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.recv[..]).expect("valid MAC key");
        mac.update(frame);
        mac.verify_slice(tag).ok()?;
        Some(frame)
    }
}

#[cfg(test)]
#[test]
fn heartbeat_mac_binds_direction_and_generation() {
    let (_, _, a) = derive(&[1; 32], b"ek", b"ct", "a", "b", true).split_with_heartbeat();
    let (_, _, b) = derive(&[1; 32], b"ek", b"ct", "a", "b", false).split_with_heartbeat();
    let (_, _, other) = derive(&[1; 32], b"ek", b"new ct", "a", "b", false).split_with_heartbeat();
    let mut packet = a.seal(b"challenge");
    assert_eq!(b.open(&packet), Some(&b"challenge"[..]));
    assert_eq!(a.open(&packet), None, "no reflection");
    assert_eq!(other.open(&packet), None, "no carryover to a new generation");
    packet[0] ^= 1;
    assert_eq!(b.open(&packet), None, "no modification");
    assert_eq!(b.open(&packet[..HeartbeatKeys::TAG_LEN - 1]), None);
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    *Nonce::from_slice(&n)
}

/// Our direction. The counter on the wire lets a write that was abandoned
/// before it reached the channel leave a gap instead of breaking the link.
pub struct Sealer {
    aead: ChaCha20Poly1305,
    next: u64,
}

impl Sealer {
    /// Seal one message. Seal and write under one lock, in write order.
    pub fn seal(&mut self, kind: Kind, body: &[u8]) -> Vec<u8> {
        let counter = self.next;
        self.next = counter.checked_add(1).expect("a link never sends 2^64 messages");
        let mut plain = Vec::with_capacity(1 + body.len());
        plain.push(kind.byte());
        plain.extend_from_slice(body);
        let sealed = self
            .aead
            .encrypt(&nonce(counter), plain.as_slice())
            .expect("ChaCha20-Poly1305 seals any length a DataChannel carries");
        plain.zeroize();
        let mut out = Vec::with_capacity(COUNTER + sealed.len());
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&sealed);
        out
    }
}

/// The peer's direction. Counters must rise: the channel is ordered, so a
/// repeated or earlier one is never the peer's.
pub struct Opener {
    aead: ChaCha20Poly1305,
    next: u64,
}

impl Opener {
    /// Open one sealed message: its kind and body.
    pub fn open(&mut self, msg: &[u8]) -> Result<(Kind, Vec<u8>), ChannelError> {
        if msg.len() < SEAL_OVERHEAD {
            return Err(ChannelError::Unsealed);
        }
        let counter = u64::from_be_bytes(msg[..COUNTER].try_into().expect("8 bytes"));
        if counter < self.next {
            return Err(ChannelError::Unsealed);
        }
        let mut plain =
            self.aead.decrypt(&nonce(counter), &msg[COUNTER..]).map_err(|_| ChannelError::Unsealed)?;
        let kind = Kind::from_byte(plain[0]).ok_or(ChannelError::Unsealed)?;
        self.next = counter.checked_add(1).ok_or(ChannelError::Unsealed)?;
        let body = plain[1..].to_vec();
        plain.zeroize();
        Ok((kind, body))
    }
}

/// The identity a link proof binds for one end of a keyed DataChannel: its
/// DTLS fingerprint followed by the link's binding. Both ends hold the same
/// binding, so the pair sorts as the fingerprints do.
pub fn link_identity(fingerprint: &str, binding: &[u8; 32]) -> String {
    format!("{fingerprint} KEX {}", hex::encode_upper(binding))
}

#[cfg(test)]
mod tests;
