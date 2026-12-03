//! WebAuthn assertion verification for passkeys and security keys (ES256).
//!
//! This is the relying-party half of an authentication ceremony, WebAuthn
//! Level 3 section 7.2, cut to what owner proof needs:
//!
//! - clientDataJSON: `type` is `webauthn.get`, `challenge` is the expected
//!   challenge (base64url, no padding), `origin` is one the relying party
//!   allows, and the ceremony was not cross-origin;
//! - authenticatorData: the RP ID hash, user presence, user verification when
//!   asked for, and no attested credential data;
//! - the ES256 signature over `authenticatorData || SHA-256(clientDataJSON)`.
//!
//! The signature counter is checked separately by [`next_sign_count`]: it is
//! state held by the device that ran the ceremony, while every other device
//! re-verifies the same assertion later from gossip, where a counter means
//! nothing.

use base64::Engine as _;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::Error;

/// The RP ID of the hosted origin page.
pub const TUNLION_RP_ID: &str = "tunlion.autumated.com";

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
/// rpIdHash (32), flags (1), signCount (4).
const AUTH_DATA_MIN: usize = 37;

/// Who the assertions are for: an RP ID and the origins allowed to run the
/// ceremony for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    rp_id: String,
    rp_id_hash: [u8; 32],
    origins: Vec<String>,
}

impl RelyingParty {
    /// `tunlion.autumated.com`, from `https://tunlion.autumated.com`.
    pub fn tunlion() -> RelyingParty {
        RelyingParty::new(TUNLION_RP_ID).expect("the built-in RP ID is valid")
    }

    /// A self-hoster's domain, from `https://<rp_id>`.
    pub fn new(rp_id: &str) -> Result<RelyingParty, Error> {
        let ok = !rp_id.is_empty()
            && rp_id.len() <= 253
            && !rp_id.starts_with(['.', '-'])
            && !rp_id.ends_with(['.', '-'])
            && !rp_id.contains("..")
            && rp_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        if !ok {
            return Err(Error::RpId);
        }
        Ok(RelyingParty {
            rp_id: rp_id.to_string(),
            rp_id_hash: Sha256::digest(rp_id.as_bytes()).into(),
            origins: vec![format!("https://{rp_id}")],
        })
    }

    /// Also allow `origin`, compared exactly: a native app's origin, or a
    /// development server.
    pub fn with_origin(mut self, origin: &str) -> RelyingParty {
        self.origins.push(origin.to_string());
        self
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn rp_id_hash(&self) -> [u8; 32] {
        self.rp_id_hash
    }
}

/// What the authenticator must have checked about the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserCheck {
    /// A touch (UP); UV may be present. What owner proof asks for by default.
    Presence,
    /// A fingerprint, face or PIN as well (UP and UV). Opt-in.
    Verification,
}

/// The three outputs of an authentication ceremony, as the client returns
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    /// ASN.1 DER ECDSA signature.
    pub signature: Vec<u8>,
}

// PROTOCOL LITERAL: the version byte of the stored assertion encoding.
const ASSERTION_V1: u8 = 1;

impl Assertion {
    /// The bytes carried as a passkey signature in a signed object:
    /// `1 | u16 len | authenticatorData | u16 len | clientDataJSON | u8 len |
    /// signature`, lengths big-endian.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.authenticator_data.len() > u16::MAX as usize
            || self.client_data_json.len() > u16::MAX as usize
            || self.signature.len() > u8::MAX as usize
        {
            return Err(Error::Malformed("assertion field too long"));
        }
        let mut out = Vec::with_capacity(6 + self.authenticator_data.len() + self.client_data_json.len() + self.signature.len());
        out.push(ASSERTION_V1);
        out.extend_from_slice(&(self.authenticator_data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.authenticator_data);
        out.extend_from_slice(&(self.client_data_json.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.client_data_json);
        out.push(self.signature.len() as u8);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Assertion, Error> {
        let mut r = Reader(bytes);
        if r.take(1)? != [ASSERTION_V1] {
            return Err(Error::Malformed("assertion version"));
        }
        let n = u16::from_be_bytes(r.array()?) as usize;
        let authenticator_data = r.take(n)?.to_vec();
        let n = u16::from_be_bytes(r.array()?) as usize;
        let client_data_json = r.take(n)?.to_vec();
        let n = r.take(1)?[0] as usize;
        let signature = r.take(n)?.to_vec();
        if !r.0.is_empty() {
            return Err(Error::Malformed("assertion trailing bytes"));
        }
        Ok(Assertion { authenticator_data, client_data_json, signature })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Malformed("assertion length"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("took N bytes"))
    }
}

/// The parts of authenticatorData a caller may want after verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticatorData {
    pub flags: u8,
    pub sign_count: u32,
}

impl AuthenticatorData {
    pub fn user_verified(&self) -> bool {
        self.flags & FLAG_UV != 0
    }
    /// The credential may be synced (an iCloud or Google passkey). The UI
    /// counts a synced passkey as one key.
    pub fn backup_eligible(&self) -> bool {
        self.flags & FLAG_BE != 0
    }
    pub fn backed_up(&self) -> bool {
        self.flags & FLAG_BS != 0
    }
}

/// Parse authenticatorData for an assertion and check its RP ID hash.
pub fn parse_authenticator_data(rp: &RelyingParty, data: &[u8]) -> Result<AuthenticatorData, Error> {
    if data.len() < AUTH_DATA_MIN {
        return Err(Error::Malformed("authenticatorData length"));
    }
    if data[..32] != rp.rp_id_hash {
        return Err(Error::RpIdHashMismatch);
    }
    let flags = data[32];
    if flags & FLAG_AT != 0 {
        return Err(Error::Malformed("attested credential data in an assertion"));
    }
    if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
        return Err(Error::Malformed("backed up but not backup eligible"));
    }
    // Extensions are CBOR this crate does not parse; the signature covers
    // them. Without the ED flag there must be nothing after the counter.
    let has_ext = flags & FLAG_ED != 0;
    if has_ext != (data.len() > AUTH_DATA_MIN) {
        return Err(Error::Malformed("authenticatorData extensions"));
    }
    let sign_count = u32::from_be_bytes(data[33..37].try_into().expect("4 bytes"));
    Ok(AuthenticatorData { flags, sign_count })
}

fn check_client_data(rp: &RelyingParty, json: &[u8], challenge: &[u8; 32]) -> Result<(), Error> {
    let v: Value = serde_json::from_slice(json).map_err(|_| Error::Malformed("clientDataJSON"))?;
    let o = v.as_object().ok_or(Error::Malformed("clientDataJSON"))?;
    let field = |k: &str| o.get(k).and_then(Value::as_str);
    if field("type") != Some("webauthn.get") {
        return Err(Error::CeremonyType);
    }
    let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge);
    if field("challenge") != Some(expected.as_str()) {
        return Err(Error::ChallengeMismatch);
    }
    let origin = field("origin").ok_or(Error::Malformed("clientDataJSON origin"))?;
    if !rp.origins.iter().any(|o| o == origin) {
        return Err(Error::OriginNotAllowed);
    }
    match o.get("crossOrigin") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Err(Error::CrossOrigin),
        Some(_) => return Err(Error::Malformed("clientDataJSON crossOrigin")),
    }
    // topOrigin is present only for a cross-origin ceremony.
    if o.contains_key("topOrigin") {
        return Err(Error::CrossOrigin);
    }
    Ok(())
}

/// Parse a P-256 public key, SEC1 compressed (33 bytes) or uncompressed (65).
pub fn public_key(sec1: &[u8]) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_sec1_bytes(sec1).map_err(|_| Error::PublicKey)
}

/// The SEC1 uncompressed public key of a COSE EC2 P-256 key, given its x and y
/// coordinates (COSE labels -2 and -3).
pub fn sec1_from_cose_xy(x: &[u8; 32], y: &[u8; 32]) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    out
}

/// Verify an assertion over `challenge` by the credential with SEC1 public key
/// `public_key`. Returns the authenticator data; the caller that ran the
/// ceremony then checks the counter with [`next_sign_count`].
pub fn verify_assertion(
    rp: &RelyingParty,
    public_key_sec1: &[u8],
    challenge: &[u8; 32],
    a: &Assertion,
    check: UserCheck,
) -> Result<AuthenticatorData, Error> {
    check_client_data(rp, &a.client_data_json, challenge)?;
    let data = parse_authenticator_data(rp, &a.authenticator_data)?;
    if data.flags & FLAG_UP == 0 {
        return Err(Error::UserNotPresent);
    }
    if check == UserCheck::Verification && !data.user_verified() {
        return Err(Error::UserNotVerified);
    }
    let key = public_key(public_key_sec1)?;
    // Authenticators may return a high-S signature; it is as valid as its
    // low-S twin, and the assertion bytes, not the signature, are what objects
    // name, so malleability does not matter here.
    let sig = Signature::from_der(&a.signature).map_err(|_| Error::Malformed("signature DER"))?;
    let mut signed = Vec::with_capacity(a.authenticator_data.len() + 32);
    signed.extend_from_slice(&a.authenticator_data);
    signed.extend_from_slice(&Sha256::digest(&a.client_data_json));
    key.verify(&signed, &sig).map_err(|_| Error::Signature)?;
    Ok(data)
}

/// Verify a passkey signature on `message` (an object's signed bytes):
/// `signature` is an [`Assertion::encode`]d assertion over
/// [`crate::challenge`] of `message`. This is what [`crate::OwnerVerifier`]
/// runs for a `p256` signer.
pub fn verify_passkey(
    rp: &RelyingParty,
    message: &[u8],
    signature: &[u8],
    public_key_sec1: &[u8],
    check: UserCheck,
) -> Result<AuthenticatorData, Error> {
    let a = Assertion::decode(signature)?;
    verify_assertion(rp, public_key_sec1, &crate::challenge(message), &a, check)
}

/// The counter to store after a ceremony, or the refusal when the counter did
/// not move forward (WebAuthn L3 7.2 step 22). An authenticator without a
/// counter (most synced passkeys) reports 0 every time, which passes while the
/// stored value is 0 too.
pub fn next_sign_count(stored: u32, seen: u32) -> Result<u32, Error> {
    if (stored == 0 && seen == 0) || seen > stored {
        Ok(seen)
    } else {
        Err(Error::CounterRegressed { stored, seen })
    }
}
