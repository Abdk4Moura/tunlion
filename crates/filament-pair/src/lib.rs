//! Tunlion PAKE core: the single pairing implementation shared by the CLI
//! (native) and the browser (wasm32). See docs/protocol/pake-pairing.md.
//!
//! A pairing [`Session`] runs symmetric SPAKE2 (`Spake2::<Ed25519Group>`,
//! either peer may initiate) together with an ML-KEM-768 exchange, and
//! derives one session key from both:
//!
//!   k = HKDF-SHA256(salt = H(transcript), ikm = K_spake2 || ss_mlkem)
//!
//! The transcript names the KEM and holds both SPAKE2 elements, the
//! encapsulation key and the ciphertext. Everything downstream (the
//! confirmation MAC, the pinned device secret, the enrolment seals) is keyed
//! by `k`, never by `K_spake2` alone. This is a combiner, not a post-quantum
//! PAKE; draft-vos-cfrg-pqpake (CPaceOQUAKE) is tracked, and nothing here
//! builds on it.
//!
//! Flow: both sides send their element and an encapsulation key. The side
//! whose element sorts lower decapsulates; the other encapsulates to it and
//! sends the ciphertext with its confirmation. See [`kem_role`].
//!
//! `confirm_mac(k, dir, fp_lo, fp_hi, caps, scope)` folds the SORTED transport
//! fingerprints, the agreed capability set and the scope, and
//! `secret_from_k(k)` is the HKDF to the 32-byte pinned secret (agreed, never
//! transmitted). Both take the SESSION key.
//!
//! Production RNG is the OS CSPRNG (getrandom: /dev/urandom on native,
//! crypto.getRandomValues on wasm).

use hkdf::Hkdf;
use zeroize::{Zeroize, Zeroizing};
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use sha2_pake::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};

type HmacSha256 = Hmac<Sha256>;

pub mod channel;
pub mod pair_words;
pub mod words;


/// The production OS CSPRNG, as an `RngCore + CryptoRng`.
pub fn os_rng() -> impl RngCore + CryptoRng {
    OsRngCompat
}

/// Domain-separation prefix for the SPAKE2 identity. BOTH peers bind to the
/// nameplate so a code is domain-separated (spec §3.1).
// PROTOCOL LITERAL: frozen, do not rename (this and the two below).
const IDENTITY_PREFIX: &[u8] = b"filament-pair-pake-v1:";
/// HKDF info that turns K into the pinned device secret (spec §5.1).
const SECRET_INFO: &[u8] = b"filament-pair-pake-v1:pinned-secret";
/// Confirmation-MAC label (spec §4). Distinct from channel/proof labels — no
/// cross-context key reuse (spec §9).
const CONFIRM_LABEL: &[u8] = b"filament-pake-confirm-v1";

/// The full SPAKE2 identity string for a nameplate.
fn identity_bytes(nameplate: &[u8]) -> Vec<u8> {
    let mut v = IDENTITY_PREFIX.to_vec();
    v.extend_from_slice(nameplate);
    v
}

/// The version on every PAKE frame. No compatibility: a frame of any other
/// version is refused. 4 since 2026-12-24 (owner decision: two builds hold no
/// link): the pairing of a build with link key exchange version 2 and the
/// direct data lane. A device of the build before claims a code and is
/// refused at its first frame, with the version sentence, from either end;
/// its ceremony link would be refused anyway, and the end that offered the
/// link key exchange saw only a closed channel.
pub const WIRE_VERSION: u64 = 4;

/// The KEM in the session key schedule, named in the transcript.
const KEM_NAME: &[u8] = b"ML-KEM-768";
/// Domain label of the session key (transcript hash and HKDF info).
const SESSION_LABEL: &[u8] = b"tunlion-pair-session-v2";
/// ML-KEM-768 encapsulation key and ciphertext sizes.
pub const KEM_KEY_LEN: usize = 1184;
pub const KEM_CIPHERTEXT_LEN: usize = 1088;
const KEM_DK_LEN: usize = 2400;

/// Which half of the KEM exchange this side does, from the two elements both
/// sides hold: the lower element decapsulates, the higher encapsulates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemRole {
    Decapsulate,
    Encapsulate,
}

/// The KEM role for `mine` against `theirs`; `None` when they are equal (our
/// own element reflected back, never an honest peer).
pub fn kem_role(mine: &[u8], theirs: &[u8]) -> Option<KemRole> {
    match mine.cmp(theirs) {
        std::cmp::Ordering::Less => Some(KemRole::Decapsulate),
        std::cmp::Ordering::Greater => Some(KemRole::Encapsulate),
        std::cmp::Ordering::Equal => None,
    }
}

/// Why a session step could not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairError {
    /// A malformed or reflected element, encapsulation key or ciphertext.
    Malformed,
    /// This side encapsulates and the peer's encapsulation key has not
    /// arrived yet: nothing was consumed, call again when it has.
    NeedKemKey,
}

/// One pairing session: a SPAKE2 run plus the ML-KEM-768 exchange.
pub struct Session {
    spake: Option<Spake2<Ed25519Group>>,
    msg: Vec<u8>,
    ek: Vec<u8>,
    dk: Box<[u8; KEM_DK_LEN]>,
    role: Option<KemRole>,
    k_spake: Option<Zeroizing<Vec<u8>>>,
    peer_msg: Option<Vec<u8>>,
    /// The ciphertext: the one we sent (encapsulator) or received (decapsulator).
    ct: Option<Vec<u8>>,
    key: Option<Zeroizing<Vec<u8>>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // The SPAKE2 key and the session key are Zeroizing and wipe themselves.
        self.dk[..].zeroize();
    }
}

impl Session {
    /// Begin a session with the OS CSPRNG.
    ///
    /// `password` = the normalized adj-animal words (NEVER sent to the server).
    /// `nameplate` = the numeric routing suffix (the only thing the server sees).
    pub fn start(password: &[u8], nameplate: &[u8]) -> Session {
        Self::start_with_rng(password, nameplate, OsRngCompat)
    }

    /// Test/interop seam: begin with a caller-supplied RNG (it also seeds the
    /// ML-KEM key pair). Production uses `start`. NEVER used on the real
    /// pairing path.
    pub fn start_with_rng<R: RngCore + CryptoRng>(password: &[u8], nameplate: &[u8], mut rng: R) -> Session {
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        let pair = libcrux_ml_kem::mlkem768::portable::generate_key_pair(seed);
        seed.zeroize();
        let (dk, ek) = pair.into_parts();
        let dk: [u8; KEM_DK_LEN] = dk.into();
        let (spake, msg) = Spake2::<Ed25519Group>::start_symmetric_with_rng(
            &Password::new(password),
            &Identity::new(&identity_bytes(nameplate)),
            rng,
        );
        Session {
            spake: Some(spake),
            msg,
            ek: ek.as_slice().to_vec(),
            dk: Box::new(dk),
            role: None,
            k_spake: None,
            peer_msg: None,
            ct: None,
            key: None,
        }
    }

    /// Our 33-byte SPAKE2 element, to relay to the peer.
    pub fn message(&self) -> &[u8] {
        &self.msg
    }

    /// Our ML-KEM-768 encapsulation key, sent with the element.
    pub fn kem_key(&self) -> &[u8] {
        &self.ek
    }

    /// Consume the peer's element (and, when this side encapsulates, its
    /// encapsulation key). Later calls are no-ops: K comes from the FIRST
    /// element only, so a copy or a different element never buys a guess.
    /// SPAKE2 alone does not prove the peer derived the same K: the caller
    /// MUST run key confirmation before trusting the session.
    pub fn finish(&mut self, peer_msg: &[u8], peer_ek: Option<&[u8]>) -> Result<(), PairError> {
        let mut coins = [0u8; 32];
        OsRngCompat.fill_bytes(&mut coins);
        let out = self.finish_with_coins(peer_msg, peer_ek, coins);
        coins.zeroize();
        out
    }

    /// Test and vector seam: [`Session::finish`] with fixed encapsulation
    /// coins. NEVER used on the real pairing path.
    pub fn finish_with_coins(&mut self, peer_msg: &[u8], peer_ek: Option<&[u8]>, mut coins: [u8; 32]) -> Result<(), PairError> {
        if self.spake.is_none() {
            return Ok(());
        }
        let role = kem_role(&self.msg, peer_msg).ok_or(PairError::Malformed)?;
        let encapsulated = match role {
            KemRole::Decapsulate => None,
            KemRole::Encapsulate => {
                let ek = peer_ek.ok_or(PairError::NeedKemKey)?;
                let ek = libcrux_ml_kem::mlkem768::MlKem768PublicKey::try_from(ek).map_err(|_| PairError::Malformed)?;
                if !libcrux_ml_kem::mlkem768::portable::validate_public_key(&ek) {
                    return Err(PairError::Malformed);
                }
                let (ct, ss) = libcrux_ml_kem::mlkem768::portable::encapsulate(&ek, coins);
                coins.zeroize();
                // Zeroizing: wiped on every path, also when SPAKE2 refuses below.
                Some((ek.as_slice().to_vec(), ct.as_slice().to_vec(), Zeroizing::new(ss)))
            }
        };
        let spake = self.spake.take().expect("checked above");
        let k = spake.finish(peer_msg).map_err(|_| PairError::Malformed)?;
        self.role = Some(role);
        self.peer_msg = Some(peer_msg.to_vec());
        self.k_spake = Some(Zeroizing::new(k));
        if let Some((ek, ct, ss)) = encapsulated {
            self.key = Some(self.derive(&ek, &ct, &ss[..]));
            self.ct = Some(ct);
        }
        Ok(())
    }

    /// Whether the peer's element was consumed (SPAKE2 done; committed to
    /// this peer). The session key may still be waiting for the ciphertext.
    pub fn has_k(&self) -> bool {
        self.k_spake.is_some()
    }

    /// Our KEM role, once the peer's element was consumed.
    pub fn role(&self) -> Option<KemRole> {
        self.role
    }

    /// The ciphertext to send with our confirmation: `Some` only on the
    /// encapsulating side, after `finish`.
    pub fn ciphertext(&self) -> Option<&[u8]> {
        match self.role {
            Some(KemRole::Encapsulate) => self.ct.as_deref(),
            _ => None,
        }
    }

    /// Decapsulating side: take the peer's ciphertext and derive the session
    /// key. Only the first ciphertext counts; later calls are no-ops.
    pub fn absorb_ciphertext(&mut self, ct: &[u8]) -> Result<(), PairError> {
        if self.role != Some(KemRole::Decapsulate) || self.key.is_some() {
            return Ok(());
        }
        let parsed = libcrux_ml_kem::mlkem768::MlKem768Ciphertext::try_from(ct).map_err(|_| PairError::Malformed)?;
        let dk = libcrux_ml_kem::mlkem768::MlKem768PrivateKey::from(&*self.dk);
        let ss = Zeroizing::new(libcrux_ml_kem::mlkem768::portable::decapsulate(&dk, &parsed));
        let mut dk: [u8; KEM_DK_LEN] = dk.into();
        dk.zeroize();
        let ek = self.ek.clone();
        self.key = Some(self.derive(&ek, ct, &ss[..]));
        self.dk[..].zeroize();
        self.ct = Some(ct.to_vec());
        Ok(())
    }

    /// The session key, once both the SPAKE2 and the KEM halves are in.
    pub fn key(&self) -> Option<&Vec<u8>> {
        self.key.as_deref()
    }

    fn derive(&self, ek: &[u8], ct: &[u8], ss: &[u8]) -> Zeroizing<Vec<u8>> {
        session_key(
            self.k_spake.as_deref().expect("SPAKE2 finished"),
            ss,
            &self.msg,
            self.peer_msg.as_deref().expect("SPAKE2 finished"),
            ek,
            ct,
        )
    }
}

/// The session key schedule: HKDF-SHA256 with the transcript hash as salt
/// and `K_spake2 || ss_mlkem` as input. The transcript is length-prefixed:
/// label, KEM name, the two elements in sorted order, the decapsulator's
/// encapsulation key, the ciphertext. Public as a test seam.
///
/// The length prefixes are u32 LITTLE-endian (frozen; the vectors pin them).
/// The link key exchange (channel key schedule in a later change) uses
/// big-endian prefixes; the two transcripts start with different labels, so
/// they never collide.
pub fn session_key(k_spake: &[u8], ss: &[u8], msg_a: &[u8], msg_b: &[u8], ek: &[u8], ct: &[u8]) -> Zeroizing<Vec<u8>> {
    use sha2_pake::Digest;
    let (lo, hi) = if msg_a < msg_b { (msg_a, msg_b) } else { (msg_b, msg_a) };
    let mut t = Sha256::new();
    for field in [SESSION_LABEL, KEM_NAME, lo, hi, ek, ct] {
        t.update((field.len() as u32).to_le_bytes());
        t.update(field);
    }
    let salt = t.finalize();
    let mut ikm = Zeroizing::new(Vec::with_capacity(k_spake.len() + ss.len()));
    ikm.extend_from_slice(k_spake);
    ikm.extend_from_slice(ss);
    // The PRK is taken out and wiped; `from_prk` keeps only HMAC state.
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&salt), &ikm);
    let prk = Zeroizing::new(<[u8; 32]>::from(prk));
    let hk = Hkdf::<Sha256>::from_prk(&prk[..]).expect("a SHA-256 PRK is 32 bytes");
    let mut out = Zeroizing::new(vec![0u8; 32]);
    hk.expand(SESSION_LABEL, &mut out).expect("32 bytes is a valid HKDF length");
    out
}

/// Introduction scope the browser binds into its confirmation MAC (the wasm
/// bindings pass it on every call). Every code flow the browser takes part in,
/// receive by code and pair by code, is Device-scoped on the CLI side
/// (`IntroScope::Device`, 0x01), and the MAC verifies only when both ends bind
/// the same byte. A CLI test pins the two together.
pub const BROWSER_SCOPE: u8 = 0x01;

/// §4 key-confirmation MAC. Folds the SORTED DTLS fingerprints (so a DTLS-layer
/// MITM is detected, §5.2) AND the agreed capability set (so a server that
/// rewrites caps breaks the MAC, §6.1). `dir` is the direction tag
/// ("A->B"/"B->A") that prevents reflection in the symmetric variant.
///
/// `caps` is the canonical capability string (callers MUST pass the SAME
/// canonical form on both sides — see `canonical_caps`). `scope` is the
/// introduction scope byte (0x00 User-scoped "reach me", 0x01 Device-scoped),
/// bound into the transcript so a confused-deputy downgrade is detected.
/// Scope is a MANDATORY parameter: there is no default, every production call
/// site must explicitly pass the scope byte it derived from the authenticated
/// introduction token (or the fixed convention for plain pair).
pub fn confirm_mac(k: &[u8], dir: &str, fp_lo: &str, fp_hi: &str, caps: &str, scope: u8) -> Vec<u8> {
    let mut m = <HmacSha256 as Mac>::new_from_slice(k).expect("HMAC accepts any key length");
    m.update(CONFIRM_LABEL);
    m.update(dir.as_bytes());
    // Length-prefix the variable fields so concatenation is unambiguous (no
    // boundary-confusion between fp_hi and caps).
    update_lp(&mut m, fp_lo.as_bytes());
    update_lp(&mut m, fp_hi.as_bytes());
    update_lp(&mut m, caps.as_bytes());
    // Scope binding: length-prefixed single byte, alongside caps + fingerprints.
    // Changing scope without re-MACing breaks confirmation (confused-deputy prevention).
    update_lp(&mut m, &[scope]);
    m.finalize().into_bytes().to_vec()
}

fn update_lp(m: &mut HmacSha256, field: &[u8]) {
    m.update(&(field.len() as u32).to_le_bytes());
    m.update(field);
}

/// Canonical role derivation for the symmetric variant (§3.1 / §4).
///
/// `start_symmetric` makes neither peer inherently "A" or "B", but the
/// confirmation MAC's direction tag MUST differ between the two sides or
/// honest pairing fails (both send the same tag) / reflection becomes possible.
/// We break the symmetry with a value BOTH sides agree on: the SORTED
/// fingerprints. The side that owns `fp_lo` is "A"; it SENDS "A->B" and EXPECTS
/// "B->A". The other side is "B"; it SENDS "B->A" and EXPECTS "A->B".
///
/// Returns `(send_dir, expect_dir)`. Both sides feed the SAME sorted (fp_lo,
/// fp_hi) into the MAC; only the direction tag distinguishes them.
pub fn confirm_dirs(my_fp: &str, fp_lo: &str) -> (&'static str, &'static str) {
    if my_fp == fp_lo {
        ("A->B", "B->A") // I am "A"
    } else {
        ("B->A", "A->B") // I am "B"
    }
}

/// Sort two fingerprints into (lo, hi) — the SAME ordering both sides and
/// `proof_for` use, so the MAC inputs match byte-for-byte.
pub fn sort_fps<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a < b { (a, b) } else { (b, a) }
}

/// High-level: compute the confirmation MAC THIS side sends, given its own and
/// the peer's fingerprint and the agreed caps. Handles sorting + role
/// derivation so callers can't get the symmetry wrong. Scope byte is MANDATORY.
pub fn our_confirm(k: &[u8], my_fp: &str, their_fp: &str, caps: &str, scope: u8) -> Vec<u8> {
    let (lo, hi) = sort_fps(my_fp, their_fp);
    let (send_dir, _expect) = confirm_dirs(my_fp, lo);
    confirm_mac(k, send_dir, lo, hi, caps, scope)
}

/// High-level: verify the peer's received confirmation MAC under OUR K.
/// Scope is MANDATORY: both sides must pass the same scope byte they derived
/// from the authenticated introduction token (or the fixed convention for plain pair).
pub fn verify_peer_confirm(k: &[u8], my_fp: &str, their_fp: &str, caps: &str, scope: u8, received: &[u8]) -> bool {
    let (lo, hi) = sort_fps(my_fp, their_fp);
    let (_send, expect_dir) = confirm_dirs(my_fp, lo);
    let expected = confirm_mac(k, expect_dir, lo, hi, caps, scope);
    ct_eq(&expected, received)
}

/// Constant-time comparison for MAC verification.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

/// §5.1 derive the 32-byte pinned device secret from K, returned as 64-hex.
/// The identity is AGREED, never transmitted. Drops straight into the existing
/// devices.json `{name, secret}` store, `channel_of`, and `proof_for`.
pub fn secret_from_k(k: &[u8]) -> String {
    let hk = Hkdf::<Sha256>::new(None, k);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(SECRET_INFO, &mut out[..])
        .expect("32 bytes is a valid HKDF length");
    hex::encode(&out[..])
}

/// Looks like a speakable CODE of the shape `word-word-DIGITS`: two lowercase
/// words, then a numeric group of at least 2 digits. A minted transfer code
/// (3 digits) and a minted pairing code (4 digits) both have it. The ONE copy:
/// the CLI, the daemon and the core all ask here. UX only, never authenticates.
pub fn is_code_shape(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 3
        && parts[0].chars().all(|c| c.is_ascii_lowercase())
        && parts[1].chars().all(|c| c.is_ascii_lowercase())
        && !parts[0].is_empty()
        && !parts[1].is_empty()
        && parts[2].len() >= 2
        && parts[2].chars().all(|c| c.is_ascii_digit())
}

/// Does this positional look like a pairing code rather than a device name?
/// WORD-WORD-NNNN or WORD-WORD-WORD-NNNN: at least two dashes and a last
/// segment of exactly four digits (the machine-assigned connect number), all
/// letters, digits and dashes. `add my-laptop-2` is a name. The ONE copy.
pub fn is_pairing_code(token: &str) -> bool {
    let segs: Vec<&str> = token.split('-').collect();
    !token.starts_with('-')
        && segs.len() >= 3
        && segs.last().map(|t| t.len() == 4 && t.chars().all(|c| c.is_ascii_digit())).unwrap_or(false)
        && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Normalize a spoken code the SAME way on every client (mirrors the backend
/// `_norm_code`): lowercase, whitespace -> dashes, strip anything outside
/// `[a-z0-9-]`, cap at 48 chars. This MUST be byte-identical to the JS
/// `normCode` or the two sides feed different passwords to SPAKE2 and derive
/// different K (the §3.1 footgun in another guise).
pub fn norm_code(raw: &str) -> String {
    let lowered = raw.trim().to_lowercase();
    // collapse any run of whitespace to a single dash
    let mut spaced = String::with_capacity(lowered.len());
    let mut prev_ws = false;
    for ch in lowered.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                spaced.push('-');
            }
            prev_ws = true;
        } else {
            spaced.push(ch);
            prev_ws = false;
        }
    }
    let filtered: String = spaced.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-').collect();
    filtered.chars().take(48).collect()
}

/// Code-entry cleanup, deliberately separate from the released PAKE normalizer.
/// Invalid characters separate words instead of silently joining them. No cap:
/// callers must reject oversize input before invoking the protocol normalizer.
/// The trailing separator is retained for an editor positioned between words.
pub fn format_code_input(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out
}

/// Final code-entry cleanup. Only call after reserving non-code input categories.
pub fn canonical_code_input(raw: &str) -> String {
    format_code_input(raw).trim_end_matches('-').to_string()
}

#[cfg(test)]
mod code_input_tests {
    #[test]
    fn golden_entry_cleanup_is_idempotent_under_released_protocol_normalization() {
        for line in include_str!("../tests/code-input-cases.txt").lines() {
            if line.is_empty() || line.starts_with('#') { continue; }
            let (raw, expected) = line.split_once('|').expect("input|expected");
            let actual = super::canonical_code_input(raw);
            assert_eq!(actual, expected);
            assert_eq!(super::norm_code(&actual), actual);
        }
        assert_eq!(super::format_code_input("brave!!!"), "brave-");
        assert_eq!(super::canonical_code_input(&"a".repeat(49)).len(), 49);
        // Freeze the released primitive: entry cleanup is not a wire change.
        assert_eq!(super::norm_code("brave!otter"), "braveotter");
    }
}

/// Split a normalized spoken code into (nameplate, password). The nameplate is
/// the TRAILING numeric group (after the LAST dash); the password is everything
/// before it. Mirrors the JS `splitCode`. Example:
///   "brave-otter-ruby-314" -> nameplate "314", password "brave-otter-ruby".
/// If there is no dash, the whole thing is treated as the nameplate (password
/// empty) — a degenerate input that will simply fail confirmation.
pub fn split_code(normalized: &str) -> (String, String) {
    match normalized.rfind('-') {
        Some(i) => (normalized[i + 1..].to_string(), normalized[..i].to_string()),
        None => (normalized.to_string(), String::new()),
    }
}

/// Split a user-CHOSEN code (creation side) into (password, optional nameplate).
/// Trims surrounding dashes. The trailing dash-group is the nameplate ONLY if it
/// matches the server nameplate shape (3-5 ASCII digits); otherwise the whole
/// trimmed string is the password and the nameplate is machine-assigned.
///
/// Unlike `split_code` (which strips the trailing group UNCONDITIONALLY as the
/// nameplate — correct for CLAIMING a minted code), this is the CREATION side
/// where a two-word phrase like `gigantic-element` must keep BOTH words as the
/// password. Mirrors the JS `splitChosenCode`.
pub fn split_chosen_code(normalized: &str) -> (String, Option<String>) {
    let trimmed = normalized.trim_matches('-');
    if let Some(i) = trimmed.rfind('-') {
        let after = &trimmed[i + 1..];
        let before = &trimmed[..i];
        if !before.is_empty()
            && (3..=5).contains(&after.len())
            && after.bytes().all(|b| b.is_ascii_digit())
        {
            return (before.to_string(), Some(after.to_string()));
        }
    }
    (trimmed.to_string(), None)
}

/// Canonicalize a capability set so BOTH sides MAC the identical string:
/// trimmed, lowercased, de-duplicated, sorted, comma-joined. Empty set -> "".
pub fn canonical_caps(caps: &[String]) -> String {
    let mut v: Vec<String> = caps
        .iter()
        .map(|c| c.trim().to_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v.join(",")
}

/// Test and vector seam: a deterministic RNG (SHA-256 of seed and a counter),
/// so known-answer vectors can pin a whole session. NEVER used on the real
/// pairing path, which takes the OS CSPRNG.
pub struct VectorRng {
    seed: [u8; 32],
    counter: u64,
    buf: Vec<u8>,
}

impl VectorRng {
    pub fn new(seed: [u8; 32]) -> VectorRng {
        VectorRng { seed, counter: 0, buf: Vec::new() }
    }
}

impl RngCore for VectorRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        use sha2_pake::Digest;
        for d in dest.iter_mut() {
            if self.buf.is_empty() {
                let mut h = Sha256::new();
                h.update(self.seed);
                h.update(self.counter.to_le_bytes());
                self.counter += 1;
                self.buf = h.finalize().to_vec();
                self.buf.reverse();
            }
            *d = self.buf.pop().expect("refilled above");
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for VectorRng {}

// --------------------------------------------------------------------------
// OsRng wrapper. spake2 0.4 needs rand_core 0.6's RngCore+CryptoRng. We feed
// it directly from getrandom so there is no extra RNG dependency and the same
// code path is used on native and wasm.
// --------------------------------------------------------------------------
struct OsRngCompat;
impl RngCore for OsRngCompat {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("OS CSPRNG unavailable");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        getrandom::getrandom(dest).map_err(|e| rand_core::Error::from(e.code()))
    }
}
impl CryptoRng for OsRngCompat {}

// --------------------------------------------------------------------------
// wasm-bindgen surface (browser). Replaces the spike's C-ABI Mutex handle
// table with a real JS-owned object. The browser drives: new PakeSession ->
// .message() -> (relay) -> .finish(peer) -> .confirmMac(...) / .secret().
// --------------------------------------------------------------------------
#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use wasm_bindgen::prelude::*;

    /// A live pairing session for the browser (SPAKE2 plus ML-KEM-768). Owns
    /// the secret scalar and the decapsulation key.
    #[wasm_bindgen]
    pub struct PakeSession {
        inner: Session,
    }

    #[wasm_bindgen]
    impl PakeSession {
        /// Begin with the OS CSPRNG (crypto.getRandomValues).
        #[wasm_bindgen(constructor)]
        pub fn new(password: &[u8], nameplate: &[u8]) -> PakeSession {
            PakeSession { inner: Session::start(password, nameplate) }
        }

        /// Vector seam: a session whose randomness comes from a 32-byte seed.
        #[wasm_bindgen(js_name = fromSeed)]
        pub fn from_seed(password: &[u8], nameplate: &[u8], seed: &[u8]) -> Result<PakeSession, JsValue> {
            let seed: [u8; 32] = seed.try_into().map_err(|_| JsValue::from_str("seed must be 32 bytes"))?;
            Ok(PakeSession { inner: Session::start_with_rng(password, nameplate, VectorRng::new(seed)) })
        }

        /// Vector seam: [`PakeSession::finish_js`] with fixed encapsulation coins.
        #[wasm_bindgen(js_name = finishWithCoins)]
        pub fn finish_with_coins_js(&mut self, peer_msg: &[u8], peer_ek: &[u8], coins: &[u8]) -> String {
            let Ok(coins) = <[u8; 32]>::try_from(coins) else { return "malformed".to_string() };
            let ek = (!peer_ek.is_empty()).then_some(peer_ek);
            match self.inner.finish_with_coins(peer_msg, ek, coins) {
                Ok(()) => "ok",
                Err(PairError::NeedKemKey) => "wait",
                Err(PairError::Malformed) => "malformed",
            }
            .to_string()
        }

        /// The 33-byte outbound SPAKE2 element to relay to the peer.
        #[wasm_bindgen(js_name = message)]
        pub fn message(&self) -> Vec<u8> {
            self.inner.message().to_vec()
        }

        /// Our ML-KEM-768 encapsulation key, sent with the element.
        #[wasm_bindgen(js_name = kemKey)]
        pub fn kem_key(&self) -> Vec<u8> {
            self.inner.kem_key().to_vec()
        }

        /// Consume the peer's element and encapsulation key (empty when the
        /// payload had none). Returns "ok", "wait" (this side encapsulates and
        /// has no key yet; nothing consumed) or "malformed".
        #[wasm_bindgen(js_name = finish)]
        pub fn finish_js(&mut self, peer_msg: &[u8], peer_ek: &[u8]) -> String {
            let ek = (!peer_ek.is_empty()).then_some(peer_ek);
            match self.inner.finish(peer_msg, ek) {
                Ok(()) => "ok",
                Err(PairError::NeedKemKey) => "wait",
                Err(PairError::Malformed) => "malformed",
            }
            .to_string()
        }

        /// Whether the peer's element was consumed.
        #[wasm_bindgen(js_name = hasK)]
        pub fn has_k(&self) -> bool {
            self.inner.has_k()
        }

        /// Whether the session key exists (both halves in).
        #[wasm_bindgen(js_name = hasKey)]
        pub fn has_key(&self) -> bool {
            self.inner.key().is_some()
        }

        /// The ciphertext to send with our confirmation (encapsulating side).
        #[wasm_bindgen(js_name = ciphertext)]
        pub fn ciphertext_js(&self) -> Option<Vec<u8>> {
            self.inner.ciphertext().map(<[u8]>::to_vec)
        }

        /// Decapsulating side: take the peer's ciphertext. false if malformed.
        #[wasm_bindgen(js_name = absorbCiphertext)]
        pub fn absorb_ciphertext_js(&mut self, ct: &[u8]) -> bool {
            self.inner.absorb_ciphertext(ct).is_ok()
        }

        /// The confirmation MAC THIS side sends; None until the session key
        /// exists. Handles fingerprint sorting + symmetric role derivation.
        #[wasm_bindgen(js_name = ourConfirm)]
        pub fn our_confirm_js(&self, my_fp: &str, their_fp: &str, caps: &str) -> Option<Vec<u8>> {
            self.inner.key().map(|k| super::our_confirm(k, my_fp, their_fp, caps, BROWSER_SCOPE))
        }

        /// Verify the peer's confirmation MAC under the session key.
        #[wasm_bindgen(js_name = verifyPeerConfirm)]
        pub fn verify_peer_confirm_js(&self, my_fp: &str, their_fp: &str, caps: &str, received: &[u8]) -> bool {
            match self.inner.key() {
                Some(k) => super::verify_peer_confirm(k, my_fp, their_fp, caps, BROWSER_SCOPE, received),
                None => false,
            }
        }

        /// The 64-hex pinned secret, from the session key.
        #[wasm_bindgen(js_name = secret)]
        pub fn secret_js(&self) -> Option<String> {
            self.inner.key().map(|k| super::secret_from_k(k))
        }
    }

    /// The offerer's half of the link key exchange (`channel`): the side that
    /// created the DataChannel sends `offer()` first.
    #[wasm_bindgen]
    pub struct ChannelOfferer {
        inner: Option<channel::Offerer>,
        offer: Vec<u8>,
    }

    #[wasm_bindgen]
    impl ChannelOfferer {
        #[wasm_bindgen(constructor)]
        pub fn new() -> ChannelOfferer {
            let (inner, offer) = channel::Offerer::start();
            ChannelOfferer { inner: Some(inner), offer }
        }

        /// Vector seam: the key pair from a fixed 64-byte seed.
        #[wasm_bindgen(js_name = fromSeed)]
        pub fn from_seed(seed: &[u8]) -> Result<ChannelOfferer, JsValue> {
            let seed: [u8; 64] = seed.try_into().map_err(|_| JsValue::from_str("seed must be 64 bytes"))?;
            let (inner, offer) = channel::Offerer::from_seed(seed);
            Ok(ChannelOfferer { inner: Some(inner), offer })
        }

        pub fn offer(&self) -> Vec<u8> {
            self.offer.clone()
        }

        /// Take the answer; throws the refusal sentence when it is not one.
        /// Consumes the key pair: a second call throws.
        pub fn finish(&mut self, answer: &[u8], fp_offerer: &str, fp_answerer: &str) -> Result<ChannelKeys, JsValue> {
            let inner = self.inner.take().ok_or_else(|| JsValue::from_str("the exchange already finished"))?;
            inner
                .finish(answer, fp_offerer, fp_answerer)
                .map(ChannelKeys::from)
                .map_err(|e| JsValue::from_str(&e.to_string()))
        }
    }

    /// The answerer's half: the answer to send, then the keys.
    #[wasm_bindgen]
    pub struct ChannelAnswer {
        answer: Vec<u8>,
        keys: Option<channel::Keys>,
    }

    #[wasm_bindgen]
    impl ChannelAnswer {
        pub fn answer(&self) -> Vec<u8> {
            self.answer.clone()
        }

        /// The keys; a second call throws.
        pub fn keys(&mut self) -> Result<ChannelKeys, JsValue> {
            self.keys.take().map(ChannelKeys::from).ok_or_else(|| JsValue::from_str("keys already taken"))
        }
    }

    /// Answer an offer; throws the refusal sentence when it is not one.
    #[wasm_bindgen(js_name = channelAnswer)]
    pub fn channel_answer(offer: &[u8], fp_offerer: &str, fp_answerer: &str) -> Result<ChannelAnswer, JsValue> {
        channel::answer(offer, fp_offerer, fp_answerer)
            .map(|(answer, keys)| ChannelAnswer { answer, keys: Some(keys) })
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Vector seam: [`channel_answer`] with fixed encapsulation coins.
    #[wasm_bindgen(js_name = channelAnswerWithCoins)]
    pub fn channel_answer_with_coins(
        offer: &[u8],
        fp_offerer: &str,
        fp_answerer: &str,
        coins: &[u8],
    ) -> Result<ChannelAnswer, JsValue> {
        let coins: [u8; 32] = coins.try_into().map_err(|_| JsValue::from_str("coins must be 32 bytes"))?;
        channel::answer_with_coins(offer, fp_offerer, fp_answerer, coins)
            .map(|(answer, keys)| ChannelAnswer { answer, keys: Some(keys) })
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Both directions of a keyed link.
    #[wasm_bindgen]
    pub struct ChannelKeys {
        binding: [u8; 32],
        sealer: channel::Sealer,
        opener: channel::Opener,
        heartbeat: channel::HeartbeatKeys,
    }

    impl From<channel::Keys> for ChannelKeys {
        fn from(k: channel::Keys) -> ChannelKeys {
            let binding = k.binding();
            let (sealer, opener, heartbeat) = k.split_with_heartbeat();
            ChannelKeys { binding, sealer, opener, heartbeat }
        }
    }

    #[wasm_bindgen]
    impl ChannelKeys {
        #[wasm_bindgen(js_name = sealHeartbeat)]
        pub fn seal_heartbeat(&self, frame: &[u8]) -> Vec<u8> {
            self.heartbeat.seal(frame)
        }

        #[wasm_bindgen(js_name = openHeartbeat)]
        pub fn open_heartbeat(&self, frame: &[u8]) -> Option<Vec<u8>> {
            self.heartbeat.open(frame).map(<[u8]>::to_vec)
        }

        /// Seal a control message (the JSON text).
        #[wasm_bindgen(js_name = sealControl)]
        pub fn seal_control(&mut self, text: &str) -> Vec<u8> {
            self.sealer.seal(channel::Kind::Control, text.as_bytes())
        }

        /// Seal a data frame (`[sid][offset][payload]`).
        #[wasm_bindgen(js_name = sealFrame)]
        pub fn seal_frame(&mut self, frame: &[u8]) -> Vec<u8> {
            self.sealer.seal(channel::Kind::Frame, frame)
        }

        /// Open a sealed message: one kind byte (0 control, 1 frame), then the
        /// body. Throws when it does not authenticate.
        pub fn open(&mut self, msg: &[u8]) -> Result<Vec<u8>, JsValue> {
            let (kind, body) = self.opener.open(msg).map_err(|e| JsValue::from_str(&e.to_string()))?;
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(match kind {
                channel::Kind::Control => 0,
                channel::Kind::Frame => 1,
            });
            out.extend_from_slice(&body);
            Ok(out)
        }

        /// The link identity a proof binds for one end (see `channel::link_identity`).
        #[wasm_bindgen(js_name = linkIdentity)]
        pub fn link_identity(&self, fingerprint: &str) -> String {
            channel::link_identity(fingerprint, &self.binding)
        }
    }

    /// The refusal sentence, so the browser shows the CLI's words.
    #[wasm_bindgen(js_name = channelRefusalLine)]
    pub fn channel_refusal_line() -> String {
        channel::REFUSAL_LINE.to_string()
    }

    /// Canonicalize a JS string[] capability set (for confirm-MAC parity).
    #[wasm_bindgen(js_name = canonicalCaps)]
    pub fn canonical_caps_js(caps: Vec<JsValue>) -> String {
        let v: Vec<String> = caps.into_iter().filter_map(|j| j.as_string()).collect();
        super::canonical_caps(&v)
    }

    /// Constant-time MAC comparison exposed for the browser verify step.
    #[wasm_bindgen(js_name = ctEq)]
    pub fn ct_eq_js(a: &[u8], b: &[u8]) -> bool {
        super::ct_eq(a, b)
    }

    /// Normalize a spoken code (mirrors backend `_norm_code`).
    #[wasm_bindgen(js_name = normCode)]
    pub fn norm_code_js(raw: &str) -> String {
        super::norm_code(raw)
    }

    /// Split a normalized code into [nameplate, password].
    #[wasm_bindgen(js_name = splitCode)]
    pub fn split_code_js(normalized: &str) -> Vec<JsValue> {
        let (np, pw) = super::split_code(normalized);
        vec![JsValue::from_str(&np), JsValue::from_str(&pw)]
    }

    /// Split a user-CHOSEN code into [password, nameplate_or_empty_string]. The
    /// trailing group is the nameplate ONLY if it is 3-5 ASCII digits.
    #[wasm_bindgen(js_name = splitChosenCode)]
    pub fn split_chosen_code_js(normalized: &str) -> Vec<JsValue> {
        let (pw, np) = super::split_chosen_code(normalized);
        vec![
            JsValue::from_str(&pw),
            JsValue::from_str(np.as_deref().unwrap_or("")),
        ]
    }
}

/// Known-answer vectors (vectors/pair_session_v1.json): a whole session from
/// fixed seeds and coins. Shared with the browser test
/// (frontend/src/net/app/__tests__/pakeVectors.test.mjs, through the wasm
/// module).
#[cfg(test)]
mod session_vectors {
    use super::*;

    const PASSWORD: &[u8] = b"kind-hen";
    const NAMEPLATE: &[u8] = b"587";
    const FP_A: &str = "SHA-256 0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29";
    const FP_B: &str = "SHA-256 F1:F2:F3:F4:F5:F6:F7:F8:F9:FA:FB:FC:FD:FE:E0:E1:E2:E3:E4:E5:E6:E7:E8:E9:EA:EB:EC:ED:EE:EF:D0:D1";
    const CAPS: &str = "transfer";

    fn h(b: &[u8]) -> String {
        hex::encode(b)
    }

    fn vector_json() -> serde_json::Value {
        let (seed_a, seed_b, coins) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let mut a = Session::start_with_rng(PASSWORD, NAMEPLATE, VectorRng::new(seed_a));
        let mut b = Session::start_with_rng(PASSWORD, NAMEPLATE, VectorRng::new(seed_b));
        let (msg_a, ek_a, msg_b, ek_b) = (a.message().to_vec(), a.kem_key().to_vec(), b.message().to_vec(), b.kem_key().to_vec());
        a.finish_with_coins(&msg_b, Some(&ek_b), coins).expect("a finishes");
        b.finish_with_coins(&msg_a, Some(&ek_a), coins).expect("b finishes");
        let (enc, dec) = if a.role() == Some(KemRole::Encapsulate) { (&mut a, &mut b) } else { (&mut b, &mut a) };
        let ct = enc.ciphertext().expect("the encapsulating side has a ciphertext").to_vec();
        dec.absorb_ciphertext(&ct).expect("the decapsulating side absorbs it");
        let ka = a.key().expect("a keyed").clone();
        let kb = b.key().expect("b keyed").clone();
        assert_eq!(ka, kb, "both sides derive one session key");
        serde_json::json!({
            "password": String::from_utf8(PASSWORD.to_vec()).unwrap(),
            "nameplate": String::from_utf8(NAMEPLATE.to_vec()).unwrap(),
            "seed_a": h(&seed_a), "seed_b": h(&seed_b), "coins": h(&coins),
            "fp_a": FP_A, "fp_b": FP_B, "caps": CAPS, "scope": BROWSER_SCOPE,
            "msg_a": h(&msg_a), "msg_b": h(&msg_b),
            "ek_a_sha256": h(&{ use sha2_pake::Digest; Sha256::digest(&ek_a) }),
            "ek_b_sha256": h(&{ use sha2_pake::Digest; Sha256::digest(&ek_b) }),
            "a_role": format!("{:?}", a.role().unwrap()),
            "ciphertext": h(&ct),
            "session_key": h(&ka),
            "confirm_a": h(&our_confirm(&ka, FP_A, FP_B, CAPS, BROWSER_SCOPE)),
            "confirm_b": h(&our_confirm(&kb, FP_B, FP_A, CAPS, BROWSER_SCOPE)),
            "pinned_secret": secret_from_k(&ka),
        })
    }

    #[test]
    fn the_session_vectors_match() {
        let want = vector_json();
        let have: serde_json::Value =
            serde_json::from_str(include_str!("../vectors/pair_session_v1.json")).expect("vectors json");
        assert!(
            have == want,
            "the session vectors changed (the key schedule is frozen); computed:\n{}",
            serde_json::to_string_pretty(&want).unwrap()
        );
    }
}

#[cfg(test)]
mod tests {
    /// The shapes `join`, `add`, `up` and the daemon's prompt all classify by:
    /// one copy here, so a code is the same thing to every surface.
    #[test]
    fn the_code_shapes_are_one_classifier() {
        for c in ["brave-otter-3141", "brave-otter-ruby-3141", "a-b-c-1234"] {
            assert!(is_pairing_code(c), "{c} is a pairing code");
        }
        for n in ["my-laptop-2", "laptop", "-a-b-1234", "brave-otter-314", "brave-otter-31415"] {
            assert!(!is_pairing_code(n), "{n} is not");
        }
        assert!(is_code_shape("brave-otter-371") && is_code_shape("brave-otter-3141"));
        for n in ["hello", "a-b-c-d", "brave-otter-ruby-3141", "Brave-otter-3141", "brave-otter-1"] {
            assert!(!is_code_shape(n), "{n} is not a code shape");
        }
    }

    use super::*;

    // Deterministic RNG for tests ONLY (mirrors the old spike seed path) so two
    // in-process sides can be reproduced. NEVER used in production.
    struct SeedRng {
        state: [u8; 32],
        counter: u64,
        buf: [u8; 32],
        pos: usize,
    }
    impl SeedRng {
        fn new(seed: [u8; 32]) -> Self {
            SeedRng { state: seed, counter: 0, buf: [0u8; 32], pos: 32 }
        }
        fn refill(&mut self) {
            use sha2_pake::Digest;
            let mut h = Sha256::new();
            h.update(self.state);
            h.update(self.counter.to_le_bytes());
            self.buf.copy_from_slice(&h.finalize());
            self.counter += 1;
            self.pos = 0;
        }
    }
    impl RngCore for SeedRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for d in dest.iter_mut() {
                if self.pos >= 32 {
                    self.refill();
                }
                *d = self.buf[self.pos];
                self.pos += 1;
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for SeedRng {}

    /// Run the element + key + ciphertext exchange between two sessions,
    /// in process, and return both with their session keys.
    fn exchange(pw_a: &[u8], np: &[u8], seed_a: u8, pw_b: &[u8], seed_b: u8) -> (Session, Session) {
        let mut a = Session::start_with_rng(pw_a, np, SeedRng::new([seed_a; 32]));
        let mut b = Session::start_with_rng(pw_b, np, SeedRng::new([seed_b; 32]));
        let (ma, ea) = (a.message().to_vec(), a.kem_key().to_vec());
        let (mb, eb) = (b.message().to_vec(), b.kem_key().to_vec());
        a.finish(&mb, Some(&eb)).unwrap();
        b.finish(&ma, Some(&ea)).unwrap();
        let (enc, dec) = if a.ciphertext().is_some() { (&a, &mut b) } else { (&b, &mut a) };
        let ct = enc.ciphertext().unwrap().to_vec();
        dec.absorb_ciphertext(&ct).unwrap();
        (a, b)
    }

    // Two honest sides with DISTINCT fingerprints, using the REAL role
    // derivation (no hardcoded A/B). fp_a and fp_b are each side's own fp.
    const FP_A: &str = "SHA-256 AA:BB:CC";
    const FP_B: &str = "SHA-256 DD:EE:FF";
    // Scope for tests: Device-scoped is the fixed convention for plain pair (device-to-device).
    // Both sides derive scope from the authenticated token, so honest ends match.
    const SCOPE_USER: u8 = 0x00;
    const SCOPE_DEVICE: u8 = 0x01;

    #[test]
    fn mutual_key_same_password_same_secret() {
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"brave-otter", 2);
        let (ka, kb) = (a.key().unwrap().clone(), b.key().unwrap().clone());
        let caps = canonical_caps(&["transfer".into()]);
        // Fixed convention for plain pair: Device-scoped (device-to-device).
        // Both sides derive scope from the authenticated token, so honest ends match.
        let a_sends = our_confirm(&ka, FP_A, FP_B, &caps, SCOPE_DEVICE);
        let b_sends = our_confirm(&kb, FP_B, FP_A, &caps, SCOPE_DEVICE);
        assert!(verify_peer_confirm(&kb, FP_B, FP_A, &caps, SCOPE_DEVICE, &a_sends), "B verifies A");
        assert!(verify_peer_confirm(&ka, FP_A, FP_B, &caps, SCOPE_DEVICE, &b_sends), "A verifies B");
        assert_eq!(secret_from_k(&ka), secret_from_k(&kb));
        assert_eq!(secret_from_k(&ka).len(), 64);
    }

    #[test]
    fn reflection_is_rejected() {
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"brave-otter", 2);
        let (ka, _kb) = (a.key().unwrap().clone(), b.key().unwrap().clone());
        let caps = canonical_caps(&["transfer".into()]);
        // Fixed convention for plain pair: Device-scoped.
        let a_sends = our_confirm(&ka, FP_A, FP_B, &caps, SCOPE_DEVICE);
        assert!(!verify_peer_confirm(&ka, FP_A, FP_B, &caps, SCOPE_DEVICE, &a_sends), "reflection rejected");
    }

    #[test]
    fn wrong_password_confirmation_fails() {
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"tidy-walrus", 2);
        let (ka, kb) = (a.key().unwrap().clone(), b.key().unwrap().clone());
        let caps = canonical_caps(&["transfer".into()]);
        let a_sends = our_confirm(&ka, FP_A, FP_B, &caps, SCOPE_DEVICE);
        assert!(!verify_peer_confirm(&kb, FP_B, FP_A, &caps, SCOPE_DEVICE, &a_sends));
    }

    #[test]
    fn fingerprint_mismatch_confirmation_fails() {
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"brave-otter", 2);
        let (ka, kb) = (a.key().unwrap().clone(), b.key().unwrap().clone());
        let caps = canonical_caps(&["transfer".into()]);
        let mitm_to_a = "SHA-256 99:MITM:A";
        let mitm_to_b = "SHA-256 99:MITM:B";
        // Scope byte derived from authenticated token, same on both sides for honest pair.
        let a_sends = our_confirm(&ka, FP_A, mitm_to_a, &caps, SCOPE_DEVICE);
        assert!(!verify_peer_confirm(&kb, FP_B, mitm_to_b, &caps, SCOPE_DEVICE, &a_sends));
    }

    #[test]
    fn caps_tamper_confirmation_fails() {
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"brave-otter", 2);
        let (ka, kb) = (a.key().unwrap().clone(), b.key().unwrap().clone());
        let a_sends = our_confirm(&ka, FP_A, FP_B, &canonical_caps(&["transfer".into()]), SCOPE_DEVICE);
        let tampered_caps = canonical_caps(&["transfer".into(), "remote-exec".into()]);
        assert!(!verify_peer_confirm(&kb, FP_B, FP_A, &tampered_caps, SCOPE_DEVICE, &a_sends));
    }

    #[test]
    fn scope_downgrade_confirmation_fails() {
        // Confused-deputy: token scope is User on one side, Device on the other.
        // Both sides derived scope from the authenticated token; a tamper that
        // flips one side's view must break confirmation.
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"brave-otter", 2);
        let (ka, kb) = (a.key().unwrap().clone(), b.key().unwrap().clone());
        let caps = canonical_caps(&["transfer".into()]);
        // Scope byte is mandatory: User-scoped token (reach me, broad).
        let a_sends = our_confirm(&ka, FP_A, FP_B, &caps, SCOPE_USER);
        // B's view was downgraded to Device-scoped by a tampering relay.
        assert!(!verify_peer_confirm(&kb, FP_B, FP_A, &caps, SCOPE_DEVICE, &a_sends),
            "scope downgrade must be detected: User vs Device scope must break MAC");
        // And vice versa.
        let b_sends = our_confirm(&kb, FP_B, FP_A, &caps, SCOPE_DEVICE);
        assert!(!verify_peer_confirm(&ka, FP_A, FP_B, &caps, SCOPE_USER, &b_sends),
            "scope downgrade must be detected in opposite direction");
    }

    #[test]
    fn norm_and_split_match_expected() {
        assert_eq!(norm_code("  Brave Otter Ruby 314 "), "brave-otter-ruby-314");
        assert_eq!(norm_code("BRAVE-OTTER-314"), "brave-otter-314");
        let (np, pw) = split_code(&norm_code("brave-otter-ruby-314"));
        assert_eq!(np, "314");
        assert_eq!(pw, "brave-otter-ruby");
        // The two halves recombine to the original normalized code.
        let (np2, pw2) = split_code(&norm_code("brave otter 314"));
        assert_eq!((np2.as_str(), pw2.as_str()), ("314", "brave-otter"));
    }

    #[test]
    fn split_chosen_code_keeps_words_unless_numeric_nameplate() {
        // No numeric trailing group: BOTH words stay in the password.
        assert_eq!(
            split_chosen_code("gigantic-element"),
            ("gigantic-element".to_string(), None)
        );
        // Trailing dash is trimmed, not treated as an empty nameplate.
        assert_eq!(
            split_chosen_code("gigantic-element-"),
            ("gigantic-element".to_string(), None)
        );
        // Leading + trailing dashes both trimmed.
        assert_eq!(
            split_chosen_code("-gigantic-element-"),
            ("gigantic-element".to_string(), None)
        );
        // A real 3-5 digit nameplate IS split off.
        assert_eq!(
            split_chosen_code("gigantic-element-9641"),
            ("gigantic-element".to_string(), Some("9641".to_string()))
        );
        // 1 digit is NOT a nameplate (below the 3-5 digit shape) — stays a word.
        assert_eq!(
            split_chosen_code("gigantic-element-7"),
            ("gigantic-element-7".to_string(), None)
        );
        // Single word, no dash.
        assert_eq!(split_chosen_code("cat"), ("cat".to_string(), None));
    }

    #[test]
    fn full_pairing_from_spoken_code() {
        // End-to-end: creator mints a code, claimer types it. Both split+normalize
        // to the SAME (nameplate, password), feed SPAKE2, confirm, agree secret.
        let spoken = "Brave-Otter-Ruby-314";
        let (np_c, pw_c) = split_code(&norm_code(spoken)); // creator
        let (np_k, pw_k) = split_code(&norm_code(spoken)); // claimer (typed)
        assert_eq!((np_c.as_str(), pw_c.as_str()), (np_k.as_str(), pw_k.as_str()));
        let (a, b) = exchange(pw_c.as_bytes(), np_c.as_bytes(), 7, pw_k.as_bytes(), 8);
        let (ka, kb) = (a.key().unwrap().clone(), b.key().unwrap().clone());
        let caps = canonical_caps(&["transfer".into()]);
        // Plain pair convention: Device-scoped.
        assert!(verify_peer_confirm(&kb, FP_B, FP_A, &caps, SCOPE_DEVICE, &our_confirm(&ka, FP_A, FP_B, &caps, SCOPE_DEVICE)));
        assert_eq!(secret_from_k(&ka), secret_from_k(&kb));
    }

    /// A recording plus a discrete-log oracle. The test double is handed what
    /// such an oracle yields: both SPAKE2 scalars, so it reruns both sides and
    /// gets K exactly (here: by replaying the same seeded RNG). It also has the
    /// whole transcript. Without the ML-KEM shared secret it still cannot
    /// rebuild the session key, the pinned secret or a confirmation MAC, for
    /// the right password or any other.
    #[test]
    fn a_discrete_log_oracle_does_not_yield_the_pinned_secret() {
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"brave-otter", 2);
        let caps = canonical_caps(&["transfer".into()]);
        let recorded_mac = our_confirm(a.key().unwrap(), FP_A, FP_B, &caps, SCOPE_DEVICE);
        let pinned = secret_from_k(a.key().unwrap());
        let (enc, dec) = if a.ciphertext().is_some() { (&a, &b) } else { (&b, &a) };
        let (ek, ct) = (dec.kem_key().to_vec(), enc.ciphertext().unwrap().to_vec());

        for guess in [&b"brave-otter"[..], b"tidy-walrus", b"calm-heron"] {
            // The oracle's K for this guess: rerun SPAKE2 with the recovered
            // scalars (same RNG stream) under the guessed password.
            let mut a2 = Session::start_with_rng(guess, b"314", SeedRng::new([1; 32]));
            let b2 = Session::start_with_rng(guess, b"314", SeedRng::new([2; 32]));
            a2.finish(b2.message(), Some(b2.kem_key())).unwrap();
            let k_guess = a2.k_spake.clone().unwrap();
            // Every value of ss it could try is a guess at a 256-bit secret.
            for ss in [[0u8; 32], [0xff; 32]] {
                let k = session_key(&k_guess, &ss, a.message(), b.message(), &ek, &ct);
                assert_ne!(secret_from_k(&k), pinned);
                assert_ne!(our_confirm(&k, FP_A, FP_B, &caps, SCOPE_DEVICE), recorded_mac);
            }
            // The double does reproduce K itself, so the checks above are not
            // passing for want of the right K.
            if guess == b"brave-otter" {
                assert_eq!(&k_guess, a.k_spake.as_ref().unwrap(), "the double reproduces K exactly");
            }
        }
    }

    #[test]
    fn the_lower_element_decapsulates_and_both_keys_agree() {
        let (a, b) = exchange(b"brave-otter", b"314", 1, b"brave-otter", 2);
        assert_ne!(a.role(), b.role());
        let dec = if a.role() == Some(KemRole::Decapsulate) { &a } else { &b };
        let enc = if a.role() == Some(KemRole::Decapsulate) { &b } else { &a };
        assert!(dec.message() < enc.message());
        assert!(dec.ciphertext().is_none() && enc.ciphertext().unwrap().len() == KEM_CIPHERTEXT_LEN);
        assert_eq!(a.key(), b.key());
        assert_eq!(a.kem_key().len(), KEM_KEY_LEN);
    }

    #[test]
    fn a_tampered_ciphertext_breaks_confirmation() {
        let mut a = Session::start_with_rng(b"brave-otter", b"314", SeedRng::new([1; 32]));
        let mut b = Session::start_with_rng(b"brave-otter", b"314", SeedRng::new([2; 32]));
        let (ma, ea, mb, eb) = (a.message().to_vec(), a.kem_key().to_vec(), b.message().to_vec(), b.kem_key().to_vec());
        a.finish(&mb, Some(&eb)).unwrap();
        b.finish(&ma, Some(&ea)).unwrap();
        let (enc, dec) = if a.ciphertext().is_some() { (&a, &mut b) } else { (&b, &mut a) };
        let mut ct = enc.ciphertext().unwrap().to_vec();
        ct[0] ^= 1;
        dec.absorb_ciphertext(&ct).unwrap();
        let caps = canonical_caps(&["transfer".into()]);
        let sent = our_confirm(enc.key().unwrap(), FP_A, FP_B, &caps, SCOPE_DEVICE);
        assert!(!verify_peer_confirm(dec.key().unwrap(), FP_B, FP_A, &caps, SCOPE_DEVICE, &sent));
    }

    #[test]
    fn the_encapsulator_waits_for_the_key_and_refuses_a_bad_one() {
        let mut a = Session::start_with_rng(b"brave-otter", b"314", SeedRng::new([1; 32]));
        let mut b = Session::start_with_rng(b"brave-otter", b"314", SeedRng::new([2; 32]));
        let (enc, dec) = if a.message() > b.message() { (&mut a, &mut b) } else { (&mut b, &mut a) };
        let peer = dec.message().to_vec();
        assert_eq!(enc.finish(&peer, None), Err(PairError::NeedKemKey));
        assert!(!enc.has_k(), "nothing consumed while waiting");
        assert_eq!(enc.finish(&peer, Some(&[0u8; 10])), Err(PairError::Malformed));
        let mut unreduced = dec.kem_key().to_vec();
        unreduced[..KEM_KEY_LEN - 32].fill(0xff);
        assert_eq!(enc.finish(&peer, Some(&unreduced)), Err(PairError::Malformed));
        assert_eq!(enc.finish(&peer, Some(dec.kem_key())), Ok(()));
        // Our own element reflected back is refused.
        let mut c = Session::start_with_rng(b"brave-otter", b"314", SeedRng::new([3; 32]));
        let own = c.message().to_vec();
        assert_eq!(c.finish(&own, Some(&[0u8; KEM_KEY_LEN])), Err(PairError::Malformed));
    }

    #[test]
    fn canonical_caps_is_order_independent() {
        assert_eq!(
            canonical_caps(&["Transfer".into(), "clipboard".into()]),
            canonical_caps(&["clipboard".into(), "TRANSFER".into()])
        );
        assert_eq!(canonical_caps(&[]), "");
        assert_eq!(canonical_caps(&["transfer".into(), "transfer".into()]), "transfer");
    }
}

#[cfg(test)]
mod frozen_protocol_literals {
    /// FROZEN PROTOCOL CONSTANTS: these must never be renamed.
    ///
    /// Each digest was computed from the ORIGINAL (pre-rename) literal with
    /// `printf '%s' '<literal>' | sha256sum` (a trailing `\0` is part of the
    /// bytes). A digest cannot be satisfied by a find-and-replace: if a rename
    /// touches one of these literals this test fails, and the literal is what
    /// must be put back.
    #[test]
    fn pake_domains_are_frozen() {
        use sha2_pake::{Digest, Sha256};
        for (name, bytes, digest) in [
            ("IDENTITY_PREFIX", super::IDENTITY_PREFIX,
             "ab5c7de260f7f33548fbd03ff9bbfe0ae467a610b4eb6786eefaa467750b4dba"),
            ("SECRET_INFO", super::SECRET_INFO,
             "f7d0f437a6bff77a7af64c8afa44e39fcb3bdf3c215d7a253255adf408e3e0f4"),
            ("CONFIRM_LABEL", super::CONFIRM_LABEL,
             "a9740f19c0c906245e0c79b0fba39f660eaa980ddde5ad33a0bda6a86b96e869"),
        ] {
            let got: String = Sha256::digest(bytes).as_slice().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, digest, "frozen protocol literal {name} changed");
        }
    }
}
