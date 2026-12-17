//! Shared SPAKE2 key-agreement ceremony, used by BOTH `pair` and the transfer
//! path (`send --code` / `recv <code>`).
//!
//! The pairing command historically inlined the whole L1-a SPAKE2 ceremony in
//! `pair_cmd`. The transfer path had NO PAKE at all (it used the legacy
//! server-minted v1 code, and `send --remember` handed a plaintext secret over
//! the DataChannel). This module factors the ceremony out so the two flows run
//! the IDENTICAL handshake and differ ONLY in what they do with the result:
//!
//!   * `pair`    : run the ceremony, then PERSIST the agreed secret (a known
//!                 device) via `devices_store_v2`.
//!   * transfer  : run the ceremony, VERIFY it, then DISCARD the secret. The
//!                 ceremony authenticates the link (mutual auth, MITM-detectable
//!                 via the DTLS-fingerprint-bound confirmation MAC); the transfer
//!                 keeps no lasting trust. "Link with mutual auth, then forget."
//!
//! SECURITY INVARIANTS (shared by both callers, enforced here):
//!   - The PAKE words (password) NEVER cross the signaling server. Only the
//!     numeric nameplate is sent (by the caller, via pair-create / pair-claim).
//!     This module only ever relays the opaque 33-byte SPAKE2 element and the
//!     32-byte confirmation MAC over the `signal` channel.
//!   - The confirmation MAC binds BOTH sides' DTLS fingerprints (and the agreed
//!     caps), so a server/relay that substitutes a DTLS cert is DETECTED and the
//!     ceremony ABORTS, agreeing nothing.
//!   - The agreed secret is HKDF(K): agreed on both sides, never transmitted.
//!     The transfer caller throws it away; only `pair` (or `--remember`) stores.
//!
//! This is a pure protocol state machine: it never touches the network or the
//! `Conn`. The caller drives it from its event loop, feeding in the peer's
//! signal payloads and the link's DTLS fingerprints, and relaying the opaque
//! payloads this module produces. That keeps it unit-testable end to end (two
//! in-process ceremonies, no sockets), see the tests at the bottom.

use filament_pair::{PairError, Session, WIRE_VERSION as PAKE_VERSION};
use serde_json::{json, Value};
use filament_transport::clock::Instant;

use crate::retry::Resend;

/// What a person sees when the other side reports that the code did not match
/// (its confirmation check failed). Unauthenticated: it only ends a ceremony
/// that has not settled, which dropping frames could do anyway.
pub(crate) const PEER_REFUSED: &str = "the other device could not confirm the code: wrong code, or the connection is being tampered with";

/// Why a pairing with a build that predates the ML-KEM exchange is refused.
const OLD_PEER: &str = "the other device runs a tunlion version without the current pairing \
key exchange; update both devices, then pair again";

/// Versioned purpose binding carried by the EXISTING PAKE relay frames. A
/// digest observed before confirmation is untrusted; only successful mutual
/// confirmation authenticates it. Ordinary pairing cannot accept this purpose.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TemporaryBinding {
    pub offer_id: String,
    pub revision: u64,
    pub offer_digest: [u8; 32],
    pub host_peer: [u8; 32],
}

impl TemporaryBinding {
    pub fn new(host_peer: [u8; 32], spec: &crate::access::AccessSpec,
        lifetime: crate::access::Lifetime, claim_expires_at: u64) -> Result<Self, crate::access::AccessError> {
        let mut random = [0;32];
        getrandom::getrandom(&mut random).map_err(|_| crate::access::AccessError::Unavailable)?;
        let mut binding = Self { offer_id: hex::encode(random), revision: 1, offer_digest: [0;32], host_peer };
        binding.offer_digest = binding.digest_for(spec, lifetime, claim_expires_at)?;
        Ok(binding)
    }

    pub(crate) fn digest_for(&self, spec: &crate::access::AccessSpec,
        lifetime: crate::access::Lifetime, claim_expires_at: u64) -> Result<[u8;32], crate::access::AccessError> {
        spec.validate()?;
        let bytes = serde_json::to_vec(&("tunlion/temporary-offer/v1", &self.offer_id,
            self.revision, self.host_peer, spec, lifetime, claim_expires_at))
            .map_err(|_| crate::access::AccessError::InvalidSpec)?;
        Ok(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref().try_into().expect("SHA256 length"))
    }
}

/// See [`Ceremony::temporary_session_value`]. `secret` is the 64-hex pinned
/// secret; anything else is refused. Pure.
pub fn temporary_session_value(secret: &str) -> Result<[u8; 32], crate::access::AccessError> {
    let raw = hex::decode(secret).ok().filter(|raw| raw.len() == 32).ok_or(crate::access::AccessError::NotAccepted)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"tunlion/temporary-session/v1\0");
    ctx.update(&raw);
    Ok(ctx.finish().as_ref().try_into().expect("SHA256 length"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemporaryRole { Host, Recipient }
impl TemporaryRole {
    fn wire(self) -> &'static str { match self { Self::Host => "host", Self::Recipient => "recipient" } }
    fn opposite(self) -> Self { match self { Self::Host => Self::Recipient, Self::Recipient => Self::Host } }
}

/// Inspect only to choose the PAKE state machine before sending the recipient's
/// first element. This is UNAUTHENTICATED negotiation, never actionable review.
/// A recognizable temporary marker with malformed binding fails closed.
pub fn inspect_temporary_binding(data: &Value) -> Result<Option<TemporaryBinding>, crate::access::AccessError> {
    match data.get("purpose") {
        None if data.get("access_binding").is_none() => Ok(None),
        Some(value) if value.as_str() == Some("temporary-access-v1") && data["access_role"].as_str() == Some("host") => {
            let binding: TemporaryBinding = serde_json::from_value(data["access_binding"].clone()).map_err(|_| crate::access::AccessError::InvalidSpec)?;
            if binding.offer_id.len() != 64 || !binding.offer_id.bytes().all(|b| b.is_ascii_hexdigit()) || binding.revision == 0 {
                return Err(crate::access::AccessError::InvalidSpec);
            }
            Ok(Some(binding))
        }
        _ => Err(crate::access::AccessError::Unsupported),
    }
}

/// The capability set v2 first-pairing / ephemeral transfer-auth agrees on.
/// "transfer" is the L0 baseline (always allowed); deny-by-default future caps
/// are NOT granted here. BOTH sides MAC the identical canonical string or
/// confirmation fails (spec §8 / gate 5), so this default is fixed.
pub fn pair_v2_caps() -> Vec<String> {
    vec!["transfer".to_string()]
}

/// Base64 (no external dep). Used only for the 33-byte SPAKE2 element / 32-byte
/// MAC opaque payloads on the signal relay. Mirrors the browser's b64.
pub fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let s: Vec<u8> = s.bytes().filter(|&b| b != b'=' && !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        let mut bits = 0;
        for &c in chunk {
            n = (n << 6) | val(c)?;
            bits += 6;
        }
        n <<= 24 - bits;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Outcome of feeding an inbound `signal` payload into the ceremony.
#[derive(Debug)]
pub enum Inbound {
    /// The payload WAS a PAKE message (consumed). The caller must NOT route it
    /// into the WebRTC signal path. Drive the ceremony again afterwards.
    Consumed,
    /// The payload was malformed key-exchange material. The caller MUST abort
    /// the ceremony loudly (agree nothing) with this message.
    Abort(String),
    /// Not a PAKE payload (it is SDP/ICE); fall through to the WebRTC path.
    Ignored,
    /// A re-sent copy of the peer's confirmation, which this ceremony already
    /// verified: the peer is still waiting for OURS, so it was lost. Relay this
    /// payload (our same confirmation) back to that peer. Nothing else changed;
    /// it is not a new ceremony step and never a second attempt.
    Reply(Value),
}

/// One SPAKE2 ceremony with one peer. Holds all the protocol state the loops
/// previously inlined (the live session, our element, derived K, the sent-flags)
/// so both `pair` and the transfer path drive it identically.
pub struct Ceremony {
    confirmed_fingerprints: Option<(String, String)>,
    /// The fingerprint pairs of the links this ceremony has run on, newest
    /// last (at most 4). A confirmation made for an earlier one comes from a
    /// peer that holds K after the link was replaced: a stale copy, never a
    /// wrong code (the browser's rule, pakePairing.js `_madeForStaleLink`).
    links_seen: Vec<(String, String)>,
    stale_confirms: u32,
    temporary: Option<(TemporaryBinding, TemporaryRole)>,
    /// A temporary host's record of the claimer's SPAKE2 element: the first
    /// one seen, ordinary or with the purpose. Every later copy must be the
    /// same element, so one code buys one password guess.
    claimer_element: Option<Vec<u8>>,
    /// The agreed capability set (relayed in the confirm payload) and its
    /// canonical form (fed to the MAC).
    caps: Vec<String>,
    caps_canon: String,
    /// Introduction scope byte (0x00 User, 0x01 Device), MANDATORY, bound into
    /// the confirmation transcript alongside caps + sorted DTLS fingerprints.
    /// Derived from the authenticated introduction token; no default.
    scope: u8,
    /// The pairing session: SPAKE2 plus the ML-KEM-768 exchange. Holds our
    /// element and encapsulation key, and the session key once both halves
    /// are in (held until confirmation, then HKDF'd to the secret).
    session: Session,
    /// The agreed pinned secret (HKDF(K)); set ONLY after confirmation passes.
    secret: Option<String>,
    /// Abort reason if the ceremony was refused (wrong code / tampering / etc.).
    aborted: Option<String>,
    /// The refusal to tell the peer, once, after our confirmation check failed.
    refusal_out: Option<Value>,
    sent_msg: bool,
    sent_confirm: bool,
    /// Re-sends whichever of our element / confirmation is current until the
    /// peer's confirmation is verified (see [`Resend`]).
    resend: Resend,
    /// The public routing nameplate this ceremony is for. Carried (as `np`) on
    /// every payload so a peer can tell whose ceremony a message belongs to:
    /// two concurrent `send --code` on one device share the sender's auto room,
    /// and a receiver claiming one code meets BOTH senders there. The nameplate
    /// already crosses the server (pair-create / pair-claim); it is routing, not
    /// a secret, and changing it cannot make a ceremony agree (SPAKE2 binds it).
    nameplate: String,
    /// The peer said it can take a direct QUIC connection (`"direct": true` on
    /// its PAKE payloads). A browser cannot, and never says so. Promoting a
    /// browser to direct QUIC tears down the WebRTC link it is using, and the
    /// re-established link never came back, so a code transfer to a browser
    /// stalled forever after "authenticated". Only routing, not a secret: a
    /// server that strips it just keeps the transfer on WebRTC.
    peer_direct: bool,
    /// The peer can move a live transfer to direct QUIC at a frame boundary
    /// (`handoff`, the make-before-break promotion). An older CLI advertises
    /// `direct` without this and still tears its WebRTC link down at confirm.
    peer_handoff: bool,
    /// This side will send a pairing `identity-expose` (it holds a device
    /// certificate) and re-send it until it is acknowledged. Advertised as
    /// `exposes: true` next to `expose_ack: 1` on our PAKE payloads.
    exposes: bool,
    /// The peer acknowledges a pairing `identity-expose` (`expose_ack: 1`).
    /// A 0.9.1 CLI and the browser do not: facing them the frame is sent the
    /// old way, once, and nothing waits for an answer they never send.
    peer_expose_ack: bool,
    /// The peer said it will send an `identity-expose` (`exposes: true`), so
    /// a pairing that ends without its certificate is a failure, not a
    /// pairing with an uncertified device.
    peer_exposes: bool,
}

/// Who a pairing ceremony should run with, given one inbound PAKE payload.
///
/// A claimer joins the code creator's ROOM, and everyone else on that network
/// is in the room too. Binding the ceremony to the first link that came up let
/// a bystander (another browser tab, another device on the same Wi-Fi) take
/// the creator's place: our element went to it, the creator never heard from
/// us, and pairing stalled about one time in four. The creator's own element
/// names our nameplate, so it identifies the real partner.
#[derive(Debug, PartialEq, Eq)]
pub enum Partner {
    /// From the peer we are bound to (or nobody yet): feed the ceremony.
    Ours,
    /// The real partner, and we bound a bystander: switch and resend.
    Switch,
    /// Another code's ceremony, or a stray after K: not ours, ignore it.
    Ignore,
}

/// Pure: see [`Partner`]. `addressed` is [`addressed_to`] for our nameplate
/// (None for an untagged payload from an old peer, treated as ours).
pub fn partner_for(
    bound: Option<&str>,
    from: &str,
    is_msg: bool,
    addressed: Option<bool>,
    has_k: bool,
) -> Partner {
    if addressed == Some(false) {
        return Partner::Ignore;
    }
    match bound {
        None => Partner::Ours,
        Some(b) if b == from => Partner::Ours,
        Some(_) if is_msg && addressed == Some(true) && !has_k => Partner::Switch,
        Some(_) => Partner::Ignore,
    }
}

/// Who may run this send's code ceremony. Decided per PAKE message.
#[derive(Debug, PartialEq, Eq)]
pub enum PakePartner {
    /// From the peer already running our ceremony: feed it.
    Ours,
    /// The first peer to open OUR ceremony: it becomes the partner.
    Latch,
    /// Anyone else: ignore it entirely. It may not feed, latch or abort.
    NotOurs,
}

/// Concurrent `send --code` on one device share the sender's auto room (the
/// server moves a claimer into its creator's CURRENT room), so a receiver that
/// claimed another code meets this sender as well and runs its ceremony here.
/// The sender used to latch whoever spoke first and abort the whole transfer on
/// that peer's (necessarily) failed confirmation: code 2's sender refused its
/// own, never-claimed code, and code 1's sender could lock onto code 2's
/// receiver. A message is ours when it names our nameplate (`np`), or, from a
/// build that names none, once our code has actually been claimed. Only a
/// `pake-msg` opens a ceremony; a confirm cannot come first. Pure.
pub fn pake_partner(
    latched: Option<&str>,
    from: &str,
    is_msg: bool,
    addressed: Option<bool>,
    code_claimed: bool,
) -> PakePartner {
    match latched {
        Some(p) if p == from => PakePartner::Ours,
        Some(_) => PakePartner::NotOurs,
        None => {
            let ours = match addressed {
                Some(mine) => mine,
                None => code_claimed,
            };
            if ours && is_msg {
                PakePartner::Latch
            } else {
                PakePartner::NotOurs
            }
        }
    }
}

/// Is this PAKE payload for the ceremony on `nameplate`? `Some(true)` when the
/// payload names our nameplate, `Some(false)` when it names a DIFFERENT one
/// (another code's ceremony sharing the room: never ours to answer or to fail
/// on), `None` when it names none (a build that predates the tag). Pure.
pub fn addressed_to(data: &Value, nameplate: &str) -> Option<bool> {
    data["np"].as_str().map(|np| np == nameplate)
}

impl Ceremony {
    /// Begin a symmetric SPAKE2 ceremony. `password` is the spoken words,
    /// `nameplate` the numeric routing suffix. Both sides MUST pass identical
    /// password AND nameplate (the SPAKE2 identity) or they derive different K.
    /// `scope` is the introduction scope byte (0x00 User-scoped "reach me",
    /// 0x01 Device-scoped), MANDATORY, derived from the authenticated
    /// introduction token (or the fixed convention for plain pair). Both sides
    /// must pass the SAME scope byte or confirmation fails (confused-deputy
    /// prevention). There is no default: every production call site must
    /// explicitly pass the scope it derived from the token.
    pub fn new(password: &str, nameplate: &str, caps: Vec<String>, scope: u8) -> Self {
        let caps_canon = filament_pair::canonical_caps(&caps);
        let session = Session::start(password.as_bytes(), nameplate.as_bytes());
        Ceremony {
            confirmed_fingerprints: None,
            links_seen: Vec::new(),
            stale_confirms: 0,
            temporary: None,
            claimer_element: None,
            caps,
            caps_canon,
            scope,
            session,
            secret: None,
            aborted: None,
            refusal_out: None,
            sent_msg: false,
            sent_confirm: false,
            resend: Resend::default(),
            nameplate: nameplate.to_string(),
            peer_direct: false,
            peer_handoff: false,
            exposes: false,
            peer_expose_ack: false,
            peer_exposes: false,
        }
    }

    /// Say, on our PAKE payloads, whether this side will send a pairing
    /// `identity-expose`. Set before the first payload goes out; every copy of
    /// a payload is then the same bytes. Not used by a temporary ceremony.
    pub fn set_exposes(&mut self, exposes: bool) {
        self.exposes = exposes;
    }

    /// Whether the peer acknowledges a pairing `identity-expose`.
    pub fn peer_acks_expose(&self) -> bool {
        self.peer_expose_ack
    }

    /// Whether the peer acknowledges `identity-expose` AND said it will send
    /// one: its certificate must arrive before this pairing can succeed.
    pub fn peer_will_expose(&self) -> bool {
        self.peer_expose_ack && self.peer_exposes
    }

    /// The identity-expose advertisement (`expose_ack`, `exposes`) on a
    /// standing pairing's PAKE payloads. A temporary ceremony refuses
    /// identity frames, so it advertises nothing.
    fn advertise_expose(&self, mut payload: Value) -> Value {
        if self.temporary.is_none() {
            payload["expose_ack"] = json!(1);
            if self.exposes {
                payload["exposes"] = json!(true);
            }
        }
        payload
    }

    /// Explicit opt-in. No temporary-to-standing fallback is possible: purpose
    /// metadata is checked and the purpose/digest are also inside the PAKE MAC.
    pub fn new_temporary(password: &str, nameplate: &str, binding: TemporaryBinding, role: TemporaryRole) -> Self {
        let bytes = serde_json::to_vec(&binding).expect("binding serialization");
        let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
        let caps = vec![format!("temporary-access-v1:{}", hex::encode(digest.as_ref()))];
        let mut ceremony = Self::new(password, nameplate, caps, 0x01);
        ceremony.temporary = Some((binding, role));
        ceremony
    }

    pub fn temporary_binding(&self) -> Option<&TemporaryBinding> {
        self.temporary.as_ref().map(|(binding, _)| binding)
    }

    /// Used by the embedding handoff to pin this completed ceremony to the
    /// exact existing transport link. No caller-supplied trusted flag suffices.
    pub fn confirmed_temporary_transport(&self, mine: &str, theirs: &str) -> bool {
        self.temporary.is_some() && self.secret.is_some() && self.aborted.is_none() && self.sent_confirm
            && self.confirmed_fingerprints.as_ref().is_some_and(|(a,b)|a==mine && b==theirs)
    }

    pub fn temporary_role(&self) -> Option<TemporaryRole> { self.temporary.as_ref().map(|(_,role)|*role) }

    /// The DTLS fingerprint pair `(mine, theirs)` this ceremony's confirmation
    /// verified over, once (and only once) it confirmed and was not refused.
    pub fn confirmed_fingerprints(&self) -> Option<(&str, &str)> {
        if self.secret.is_none() || self.aborted.is_some() {
            return None;
        }
        self.confirmed_fingerprints
            .as_ref()
            .map(|(mine, theirs)| (mine.as_str(), theirs.as_str()))
    }

    /// Did this ceremony confirm over exactly this transport? `mine`/`theirs`
    /// are a link's DTLS fingerprints in the order `Peer::fingerprints` gives
    /// them (ours, the peer's), the same order the confirmation bound.
    pub fn confirmed_transport(&self, mine: &str, theirs: &str) -> bool {
        self.confirmed_fingerprints() == Some((mine, theirs))
    }

    fn decorate(&self, mut payload: Value) -> Value {
        if let Some((binding, role)) = &self.temporary {
            payload["purpose"] = json!("temporary-access-v1");
            payload["access_binding"] = json!(binding);
            payload["access_role"] = json!(role.wire());
        }
        payload
    }

    fn confirm_canon(&self, my_fp: &str, their_fp: &str) -> String {
        match &self.temporary {
            None => self.caps_canon.clone(),
            Some((_, role)) => {
                let (host, recipient) = match role { TemporaryRole::Host => (my_fp, their_fp), TemporaryRole::Recipient => (their_fp, my_fp) };
                // Role mapping is authenticated, not merely an unsigned relay field.
                format!("{}|roles:{}", self.caps_canon, serde_json::to_string(&(host,recipient)).expect("fingerprints"))
            }
        }
    }

    /// The per-session value a possession proof is bound to:
    /// SHA-256("tunlion/temporary-session/v1\0" || pinned secret). The pinned
    /// secret is HKDF(K), exists only after mutual confirmation, and is the
    /// value both the CLI and the browser's PAKE session expose, so one
    /// definition serves both ends (pinned by proofs/temporary_access_vectors.json).
    fn temporary_session_value(&self) -> Result<[u8; 32], crate::access::AccessError> {
        let secret = self.secret.as_deref().ok_or(crate::access::AccessError::NotAccepted)?;
        temporary_session_value(secret)
    }

    /// Sign only after mutual PAKE confirmation. This challenge binds possession
    /// to this PAKE session, purpose, role and both device keys; it reveals no K.
    pub fn temporary_possession_message(&self, sender: [u8;32], receiver: [u8;32]) -> Result<Vec<u8>, crate::access::AccessError> {
        let Some((binding, role)) = &self.temporary else { return Err(crate::access::AccessError::Unsupported); };
        if self.secret.is_none() || self.aborted.is_some() { return Err(crate::access::AccessError::NotAccepted); }
        if sender == receiver { return Err(crate::access::AccessError::InvalidProof); }
        let session = self.temporary_session_value()?;
        let host = match role { TemporaryRole::Host => sender, TemporaryRole::Recipient => receiver };
        if binding.host_peer != host { return Err(crate::access::AccessError::WrongPeer); }
        serde_json::to_vec(&("tunlion/temporary-possession/v1", binding, session, role.wire(), sender, receiver))
            .map_err(|_| crate::access::AccessError::InvalidSpec)
    }

    pub fn authenticate_temporary_peer(&self, local: [u8;32], peer: [u8;32], signature: [u8;64])
        -> Result<crate::access::ProvenPeer, crate::access::AccessError> {
        let Some((binding, role)) = &self.temporary else { return Err(crate::access::AccessError::Unsupported); };
        if self.secret.is_none() || self.aborted.is_some() { return Err(crate::access::AccessError::NotAccepted); }
        if local == peer { return Err(crate::access::AccessError::InvalidProof); }
        let host = match role { TemporaryRole::Host => local, TemporaryRole::Recipient => peer };
        if binding.host_peer != host { return Err(crate::access::AccessError::WrongPeer); }
        let session = self.temporary_session_value()?;
        let bytes = serde_json::to_vec(&("tunlion/temporary-possession/v1", binding, session, role.opposite().wire(), peer, local))
            .map_err(|_| crate::access::AccessError::InvalidSpec)?;
        filament_id::verify_possession_sig(&peer, &bytes, &signature).map_err(|_| crate::access::AccessError::InvalidProof)?;
        Ok(crate::access::ProvenPeer::from_temporary_proof(peer, binding.offer_digest))
    }

    /// A control payload on the existing proven transport, not a new channel.
    /// Its signature must be over `temporary_possession_message(sender,receiver)`.
    pub fn temporary_proof_payload(&self, sender: [u8;32], receiver: [u8;32], signature: [u8;64])
        -> Result<Value, crate::access::AccessError> {
        let message = self.temporary_possession_message(sender, receiver)?;
        filament_id::verify_possession_sig(&sender, &message, &signature).map_err(|_| crate::access::AccessError::InvalidProof)?;
        Ok(json!({"type":"access-possession", "v":1, "peer":hex::encode(sender), "signature":hex::encode(signature)}))
    }

    pub fn authenticate_temporary_payload(&self, local: [u8;32], payload: &Value)
        -> Result<crate::access::ProvenPeer, crate::access::AccessError> {
        if payload["type"].as_str() != Some("access-possession") || payload["v"].as_u64() != Some(1) {
            return Err(crate::access::AccessError::Unsupported);
        }
        let decode = |field: &str, size: usize| -> Result<Vec<u8>, crate::access::AccessError> {
            let value = payload[field].as_str().ok_or(crate::access::AccessError::InvalidProof)?;
            if value.len() != size * 2 { return Err(crate::access::AccessError::InvalidProof); }
            hex::decode(value).map_err(|_| crate::access::AccessError::InvalidProof)
        };
        let key = decode("peer", 32)?.try_into().map_err(|_| crate::access::AccessError::InvalidProof)?;
        let signature = decode("signature", 64)?.try_into().map_err(|_| crate::access::AccessError::InvalidProof)?;
        self.authenticate_temporary_peer(local, key, signature)
    }

    /// Recipient-side gate before showing an actionable full scope review.
    pub fn review_temporary_offer(&self, snapshot: crate::access::AgreementSnapshot, host_signature: [u8;64],
        local_peer: [u8;32], now: u64) -> Result<crate::access::AuthenticatedReview, crate::access::AccessError> {
        let Some((binding, TemporaryRole::Recipient)) = &self.temporary else { return Err(crate::access::AccessError::Unsupported); };
        if self.secret.is_none() || self.aborted.is_some() { return Err(crate::access::AccessError::NotAccepted); }
        crate::access::AuthenticatedReview::verify(binding, snapshot, host_signature, local_peer, now)
    }

    /// Re-mint with a FRESH nameplate (and optionally fresh words) after a
    /// server `taken` collision. Resets the session and the sent-flag so the new
    /// element goes out. The caller re-emits `pair-create {nameplate}`.
    /// Scope is preserved (same introduction).
    pub fn restart(&mut self, password: &str, nameplate: &str) {
        self.session = Session::start(password.as_bytes(), nameplate.as_bytes());
        self.nameplate = nameplate.to_string();
        self.secret = None;
        self.confirmed_fingerprints = None;
        self.aborted = None;
        self.claimer_element = None;
        self.sent_msg = false;
        self.sent_confirm = false;
        self.resend = Resend::default();
    }

    /// Explicitly re-mint with a new scope (if the introduction token's scope
    /// changes, which should be rare). Used only in tests for scope-downgrade.
    #[cfg(test)]
    pub fn restart_with_scope(&mut self, password: &str, nameplate: &str, scope: u8) {
        self.session = Session::start(password.as_bytes(), nameplate.as_bytes());
        self.nameplate = nameplate.to_string();
        self.scope = scope;
        self.secret = None;
        self.confirmed_fingerprints = None;
        self.aborted = None;
        self.sent_msg = false;
        self.sent_confirm = false;
        self.resend = Resend::default();
    }

    pub fn secret(&self) -> Option<&String> {
        self.secret.as_ref()
    }

    /// Our element as a `signal` payload, without marking it sent: for a
    /// claimer offering it to every peer that comes up in the room before the
    /// creator has spoken (only the creator, who holds the code, can use it).
    pub fn msg_payload(&self) -> Value {
        self.advertise_expose(self.decorate(json!({
            "type": "pake-msg", "v": PAKE_VERSION,
            "msg": b64_encode(self.session.message()),
            "ek": b64_encode(self.session.kem_key()),
            "np": self.nameplate,
            "direct": true,
            "handoff": 1,
        })))
    }

    /// Send our element again, to a new partner: the peer it went to was a
    /// bystander in the room, not the other side of this code. Only possible
    /// before K is derived (after that the ceremony is committed to its peer).
    /// Returns whether the send was re-armed.
    pub fn rearm_msg(&mut self) -> bool {
        if self.session.has_k() {
            return false;
        }
        self.sent_msg = false;
        true
    }
    /// The abort reason, if the ceremony was refused. Callers normally act on the
    /// `Inbound::Abort` returned by `on_signal`; this accessor is used by the
    /// module's own tests to assert the terminal state.
    #[cfg(test)]
    pub fn aborted(&self) -> Option<&String> {
        self.aborted.as_ref()
    }

    /// The refusal frame to send the peer, once, after our confirmation check
    /// failed: so the other side ends with "wrong code" instead of waiting
    /// out its deadline. Callers send it before acting on the abort.
    pub fn take_refusal(&mut self) -> Option<Value> {
        self.refusal_out.take()
    }

    /// The opaque `signal` payload carrying our SPAKE2 element: the first time
    /// it is asked for, then again on the [`Resend`] backoff until our
    /// confirmation supersedes it (that carries the element too). The caller
    /// relays the returned JSON to the peer (`{to, data: <this>}`) and simply
    /// calls this every tick. Every copy is the same element: one SPAKE2
    /// session per ceremony, so a re-send is never another guess.
    pub fn take_msg_payload(&mut self) -> Option<Value> {
        self.take_msg_payload_at(Instant::now())
    }

    pub(crate) fn take_msg_payload_at(&mut self, now: Instant) -> Option<Value> {
        if !self.sent_msg {
            self.sent_msg = true;
            self.resend.arm(now);
        } else if self.sent_confirm || !self.unsettled() || !self.resend.due(now) {
            return None;
        }
        Some(self.msg_payload())
    }

    /// The opaque `signal` payload carrying our key-confirmation MAC, once K is
    /// derived: the first time it is asked for, then again on the [`Resend`]
    /// backoff until the peer's confirmation verifies. Needs both DTLS
    /// fingerprints (so the MAC binds them) AND the introduction scope byte (so
    /// a scope downgrade is detected). `None` until ready / between re-sends.
    pub fn take_confirm_payload(&mut self, my_fp: &str, their_fp: &str) -> Option<Value> {
        self.take_confirm_payload_at(my_fp, their_fp, Instant::now())
    }

    pub(crate) fn take_confirm_payload_at(&mut self, my_fp: &str, their_fp: &str, now: Instant) -> Option<Value> {
        self.note_link(my_fp, their_fp);
        self.session.key()?;
        // A refused ceremony sends nothing more. The decapsulating side gets
        // its key only from the peer's confirmation, so a refusal can come
        // before its own first confirmation would have gone out.
        if self.aborted.is_some() {
            return None;
        }
        if !self.sent_confirm {
            self.sent_confirm = true;
            self.resend.arm(now);
        } else if !self.unsettled() || !self.resend.due(now) {
            return None;
        }
        self.confirm_payload(my_fp, their_fp)
    }

    /// Neither confirmed nor refused: our current message still needs re-sending.
    fn unsettled(&self) -> bool {
        self.secret.is_none() && self.aborted.is_none()
    }

    /// Our confirmation for this link. Deterministic in K, the fingerprints, the
    /// caps and the scope, so every copy (and a reply to a duplicate) is the
    /// same. It also carries our element (`msg`): a peer whose copy of the
    /// element was lost derives K from it instead of refusing a confirmation
    /// that arrived before key exchange.
    fn confirm_payload(&self, my_fp: &str, their_fp: &str) -> Option<Value> {
        let k = self.session.key()?;
        // Scope byte is MANDATORY and is derived from the authenticated
        // introduction token (or the fixed convention for plain pair).
        let canon = self.confirm_canon(my_fp, their_fp);
        let mac = filament_pair::our_confirm(k, my_fp, their_fp, &canon, self.scope);
        let mut payload = json!({
            "type": "pake-confirm", "v": PAKE_VERSION,
            "mac": b64_encode(&mac),
            "msg": b64_encode(self.session.message()),
            "caps": self.caps.clone(),
            "scope": self.scope,
            "np": self.nameplate,
            "direct": true,
            "handoff": 1,
        });
        // The encapsulating side's ciphertext rides on its confirmation; the
        // decapsulating side cannot confirm before it has it.
        if let Some(ct) = self.session.ciphertext() {
            payload["ct"] = json!(b64_encode(ct));
        }
        Some(self.advertise_expose(self.decorate(payload)))
    }

    /// Whether the peer's element was consumed (SPAKE2 done; this ceremony
    /// is committed to its peer). The session key may still wait for the
    /// peer's ciphertext.
    pub fn has_k(&self) -> bool {
        self.session.has_k()
    }

    /// Borrow the session key once both the SPAKE2 and ML-KEM halves are in
    /// (for sealing identity-expose and enrolment frames).
    pub fn k(&self) -> Option<&Vec<u8>> {
        self.session.key()
    }

    /// Our SPAKE2 element: tests pick which side encapsulates from it.
    #[cfg(test)]
    pub(crate) fn element(&self) -> &[u8] {
        self.session.message()
    }

    /// Whether the peer can take a direct QUIC connection. False for a
    /// browser: callers must then keep the WebRTC link instead of promoting.
    pub fn peer_supports_direct(&self) -> bool {
        self.peer_direct
    }

    /// Whether the peer runs the make-before-break promotion. Without it the
    /// promotion must behave as the peer expects (tear down at confirm), or
    /// the peer's teardown and our handoff would race on a dying link.
    pub fn peer_supports_handoff(&self) -> bool {
        self.peer_direct && self.peer_handoff
    }

    /// Scope byte (mandatory, no default).
    pub fn scope(&self) -> u8 {
        self.scope
    }

    /// Canonical caps string (for possession binding).
    pub fn caps_canon(&self) -> &str {
        &self.caps_canon
    }

    /// Feed an inbound `signal` payload. PAKE messages are consumed; SDP/ICE is
    /// ignored (falls through to the WebRTC path). A `pake-confirm` carries the
    /// fingerprints to verify against (the caller supplies the link's current
    /// fingerprints). On a verified confirm the secret is derived.
    pub fn on_signal(&mut self, data: &Value, fps: Option<(&str, &str)>) -> Inbound {
        if matches!(data["type"].as_str(), Some("pake-msg") | Some("pake-confirm")) {
            // A claimer that opens before hearing the host (a browser does, so
            // a file sender that waits for it can answer) sends an ordinary
            // element first. The host neither consumes it nor fails on it: the
            // claimer re-sends the SAME element with this purpose once it
            // hears ours. Nothing is derived from an ordinary element, so
            // there is still no fallback to a standing pairing.
            //
            // One code, one guess: only the first PURPOSEFUL element (in a
            // pake-msg, or carried by a pake-confirm) is absorbed, because
            // `absorb_element` takes the SPAKE2 state; later elements are
            // no-ops, a failed confirmation aborts and the host loop exits,
            // burning the code. On top of that, the first element seen on a
            // claim is pinned and any different one ends the claim.
            if self.temporary.as_ref().is_some_and(|(_, role)| *role == TemporaryRole::Host) {
                if let Some(element) = data["msg"].as_str().and_then(b64_decode) {
                    match &self.claimer_element {
                        Some(seen) if *seen != element => {
                            self.aborted = Some("a second key-exchange element on one code".into());
                            self.secret = None;
                            return Inbound::Abort("a second key-exchange element on one code; temporary access refused".into());
                        }
                        Some(_) => {}
                        None => self.claimer_element = Some(element),
                    }
                }
                if data["type"].as_str() == Some("pake-msg") && !self.has_k()
                    && data.get("purpose").is_none() && data.get("access_binding").is_none()
                {
                    return Inbound::Consumed;
                }
            }
            let matches = match &self.temporary {
                None => data.get("purpose").is_none() && data.get("access_binding").is_none(),
                Some((binding, role)) => data["purpose"].as_str() == Some("temporary-access-v1")
                    && data["access_role"].as_str() == Some(role.opposite().wire())
                    && serde_json::from_value::<TemporaryBinding>(data["access_binding"].clone()).ok().as_ref() == Some(binding),
            };
            if !matches {
                self.aborted = Some("pairing purpose/binding mismatch".into());
                self.secret = None;
                return Inbound::Abort("pairing purpose/binding mismatch; temporary access cannot fall back to standing pairing".into());
            }
        }
        if self.aborted.is_some() { return Inbound::Abort("ceremony already aborted".into()); }
        if matches!(data["type"].as_str(), Some("pake-msg") | Some("pake-confirm"))
            && data["direct"].as_bool() == Some(true)
        {
            self.peer_direct = true;
            if data["handoff"].as_u64() == Some(1) {
                self.peer_handoff = true;
            }
        }
        // Read from either payload: the confirmation is re-sent until it
        // verifies, so by the time a secret is agreed a copy carrying the
        // advertisement has arrived even if every element copy was lost.
        if self.temporary.is_none() && matches!(data["type"].as_str(), Some("pake-msg") | Some("pake-confirm")) {
            if data["expose_ack"].as_u64() == Some(1) {
                self.peer_expose_ack = true;
                if data["exposes"].as_bool() == Some(true) {
                    self.peer_exposes = true;
                }
            }
        }
        // No compatibility: a payload of any other version is a build without
        // the ML-KEM exchange, and pairing with it is refused.
        if matches!(data["type"].as_str(), Some("pake-msg") | Some("pake-confirm") | Some("pake-refused"))
            && data["v"].as_u64() != Some(PAKE_VERSION)
        {
            // A settled ceremony keeps its outcome: a stray old frame after
            // confirmation changes nothing.
            if self.secret.is_some() {
                return Inbound::Consumed;
            }
            self.aborted = Some(OLD_PEER.to_string());
            return Inbound::Abort(OLD_PEER.to_string());
        }
        match data["type"].as_str() {
            // A re-sent element after K is a no-op: K comes from the FIRST
            // element only (the SPAKE2 session is consumed), so neither a copy
            // nor a different element can buy another guess.
            Some("pake-msg") => match self.absorb_element(data) {
                Ok(()) => Inbound::Consumed,
                Err(abort) => abort,
            },
            // The peer's confirmation check failed. Ends only a ceremony that
            // has not settled (a confirmed one keeps its outcome).
            Some("pake-refused") => {
                // Only a peer that took part (it holds our element, we hold
                // its K) can have checked a confirmation: before K, or after
                // we settled, the frame changes nothing.
                if self.secret.is_some() || !self.has_k() {
                    return Inbound::Consumed;
                }
                self.aborted = Some(PEER_REFUSED.to_string());
                Inbound::Abort(PEER_REFUSED.to_string())
            }
            Some("pake-confirm") => {
                // Our copy of the peer's element was lost: its confirmation
                // carries the same element, so derive K from that first.
                if !self.session.has_k() && data.get("msg").is_some() {
                    if let Err(abort) = self.absorb_element(data) {
                        return abort;
                    }
                }
                // The encapsulating side's confirmation carries the ciphertext
                // (only the first one counts).
                if let Some(ct) = data["ct"].as_str() {
                    let ct = b64_decode(ct).unwrap_or_default();
                    if self.session.has_k() && self.session.absorb_ciphertext(&ct).is_err() {
                        self.aborted = Some("malformed key-exchange ciphertext".to_string());
                        return Inbound::Abort("malformed key-exchange ciphertext (abort)".to_string());
                    }
                }
                let Some(k) = self.session.key().map(|k| zeroize::Zeroizing::new(k.clone())) else {
                    return Inbound::Abort(
                        "confirmation arrived before key exchange (abort)".to_string(),
                    );
                };
                let recv_mac = data["mac"].as_str().and_then(b64_decode).unwrap_or_default();
                // Without this link's fingerprints there is nothing to verify the
                // MAC against yet. Verify nothing, agree nothing: the peer re-sends
                // its confirmation until ours arrives, and a later copy is checked.
                let Some((my_fp, their_fp)) = fps else {
                    return Inbound::Consumed;
                };
                self.note_link(my_fp, their_fp);
                // We MAC against OUR fixed caps + scope, so a server that rewrites the
                // relayed `caps` or `scope` field cannot make the MAC verify. Scope
                // byte is read from the authenticated token, not a local guess.
                let verified = filament_pair::verify_peer_confirm(
                    &k,
                    my_fp,
                    their_fp,
                    &self.confirm_canon(my_fp, their_fp),
                    self.scope,
                    &recv_mac,
                );
                // Already confirmed: this is a re-send, so the peer has not heard
                // our confirmation. Answer with the same one, marked `answer` so
                // a peer that is itself confirmed never answers back (two
                // confirmed sides would otherwise ping-pong). It is never a second
                // attempt: the outcome was fixed by the first verification, and a
                // copy that does not verify (an old link's) changes nothing.
                if self.secret.is_some() {
                    if !verified || data["answer"].as_bool() == Some(true) {
                        return Inbound::Consumed;
                    }
                    self.sent_confirm = true;
                    return match self.confirm_payload(my_fp, their_fp) {
                        Some(mut reply) => {
                            reply["answer"] = json!(true);
                            Inbound::Reply(reply)
                        }
                        None => Inbound::Consumed,
                    };
                }
                if verified {
                    self.secret = Some(filament_pair::secret_from_k(&k));
                    self.confirmed_fingerprints = Some((my_fp.to_string(), their_fp.to_string()));
                    Inbound::Consumed
                } else if self.made_for_earlier_link(&k, my_fp, their_fp, &recv_mac) {
                    // Made for a link that has since been replaced: the peer
                    // holds K and re-sends for the current link. Ignore it.
                    self.stale_confirms += 1;
                    Inbound::Consumed
                } else {
                    self.aborted = Some("key confirmation failed".to_string());
                    self.refusal_out = Some(json!({ "type": "pake-refused", "v": PAKE_VERSION, "np": self.nameplate }));
                    Inbound::Abort(
                        "key confirmation failed: wrong code, or the connection is being tampered with (a server cannot forge this)".to_string(),
                    )
                }
            }
            _ => Inbound::Ignored,
        }
    }

    /// Remember the link this ceremony is running on (see `links_seen`).
    fn note_link(&mut self, mine: &str, theirs: &str) {
        if self.links_seen.last().is_some_and(|(m, t)| m == mine && t == theirs) {
            return;
        }
        self.links_seen.retain(|(m, t)| !(m == mine && t == theirs));
        self.links_seen.push((mine.to_string(), theirs.to_string()));
        if self.links_seen.len() > 4 {
            self.links_seen.remove(0);
        }
    }

    /// Does `mac` verify for a link this ceremony ran on before the current one?
    fn made_for_earlier_link(&self, k: &[u8], current_mine: &str, current_theirs: &str, mac: &[u8]) -> bool {
        self.links_seen.iter()
            .filter(|(m, t)| !(m == current_mine && t == current_theirs))
            .any(|(mine, theirs)| filament_pair::verify_peer_confirm(k, mine, theirs, &self.confirm_canon(mine, theirs), self.scope, mac))
    }

    /// Times a confirmation made for a replaced link was ignored.
    pub fn stale_confirms(&self) -> u32 {
        self.stale_confirms
    }

    /// Consume the peer's element (`data["msg"]`) and, when this side
    /// encapsulates, its encapsulation key (`data["ek"]`), once. Later copies
    /// are no-ops: the SPAKE2 session is consumed by the first. A copy without
    /// the key the encapsulating side needs (a confirmation re-carrying the
    /// element) consumes nothing and waits for the element's own payload.
    fn absorb_element(&mut self, data: &Value) -> Result<(), Inbound> {
        if self.session.has_k() {
            return Ok(());
        }
        let peer_el = data["msg"].as_str().and_then(b64_decode).unwrap_or_default();
        let peer_ek = data["ek"].as_str().and_then(b64_decode);
        match self.session.finish(&peer_el, peer_ek.as_deref()) {
            Ok(()) | Err(PairError::NeedKemKey) => Ok(()),
            Err(PairError::Malformed) => Err(Inbound::Abort("malformed key-exchange message (abort)".to_string())),
        }
    }
}

/// Test seam: run the confirmation exchange between two in-process
/// ceremonies whatever their KEM roles. The encapsulating side confirms first
/// (its confirmation brings the ciphertext), then the other answers.
// Sealed-frame helpers shared by every pairing caller (CLI pair, core
// redeem): pure over their inputs (PAKE key, link fingerprints, caps/scope,
// a signing closure); the caller owns transport and persistence.

/// The sealed `enrol-offer` a certless device sends: its device key, proven by
/// a signature over this ceremony's confirmation MAC (so it cannot be replayed
/// into another ceremony), sealed under the PAKE key. `sign` signs with the
/// device key. Pure over its inputs.
pub fn build_enrol_offer(
    k: &[u8],
    my_fp: &str,
    their_fp: &str,
    caps_canon: &str,
    scope: u8,
    device_pub: [u8; 32],
    name: &str,
    sign: &dyn Fn(&[u8]) -> Option<[u8; 64]>,
) -> Option<Value> {
    let cmv: [u8; 32] = filament_pair::our_confirm(k, my_fp, their_fp, caps_canon, scope).try_into().ok()?;
    let pmsg = filament_id::possession_msg(
        0x01,
        &cmv,
        scope,
        &filament_id::caps_digest(caps_canon),
        &[0u8; 32],
        &device_pub,
        &[0u8; 32],
    );
    let psig = sign(&pmsg)?;
    let inner = json!({
        "device_pub": hex::encode(device_pub),
        "possession_sig": hex::encode(psig),
        "name": name,
    });
    let (n, sealed) = filament_id::seal_plaintext(&filament_id::sealing_key_from_k(k), inner.to_string().as_bytes()).ok()?;
    Some(json!({"type": "enrol-offer", "v": 1, "hold": true, "nonce": hex::encode(n), "sealed": hex::encode(sealed)}))
}

/// Open a certless device's sealed `enrol-offer` and check that it proves
/// possession of the key it offers, bound to THIS ceremony (the confirmation
/// MAC over K and both link fingerprints). Returns the proven device key.
/// Refuses our own key (a reflection) and fails closed when our own key is
/// unknown. Pure over its inputs.
pub fn open_enrol_offer(
    k: &[u8],
    my_fp: &str,
    their_fp: &str,
    caps_canon: &str,
    scope: u8,
    data: &Value,
    own_device_pub: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    let nonce = hex::decode(data.get("nonce")?.as_str()?).ok()?;
    let sealed = hex::decode(data.get("sealed")?.as_str()?).ok()?;
    let nonce: [u8; 12] = nonce.try_into().ok()?;
    let pt = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &nonce, &sealed).ok()?;
    let inner: Value = serde_json::from_slice(&pt).ok()?;
    let dpub: [u8; 32] = hex::decode(inner.get("device_pub")?.as_str()?).ok()?.try_into().ok()?;
    let sig: [u8; 64] = hex::decode(inner.get("possession_sig")?.as_str()?).ok()?.try_into().ok()?;
    let (lo, hi) = filament_pair::sort_fps(my_fp, their_fp);
    let (_send, expect_dir) = filament_pair::confirm_dirs(my_fp, lo);
    let expected: [u8; 32] = filament_pair::confirm_mac(k, expect_dir, lo, hi, caps_canon, scope).try_into().ok()?;
    let msg = filament_id::possession_msg(
        0x01,
        &expected,
        scope,
        &filament_id::caps_digest(caps_canon),
        &[0u8; 32],
        &dpub,
        &[0u8; 32],
    );
    filament_id::verify_possession_sig(&dpub, &msg, &sig).ok()?;
    match own_device_pub {
        Some(own) if own != dpub => Some(dpub),
        _ => None,
    }
}

/// Open a peer's sealed `identity-expose` and check everything it claims: the
/// seal (only this ceremony's K opens it), the certificate's own signature and
/// lifetime, the possession signature over this session's confirmation MAC,
/// and that it is not our own device key reflected back. `Err` names the check
/// that refused it. Pure: the caller supplies the link's fingerprints and our
/// device key (`None` when it could not be read, which refuses).
pub fn open_identity_expose(
    data: &Value,
    k: &[u8],
    fps: Option<(&str, &str)>,
    caps_canon: &str,
    scope: u8,
    own_dpub: Option<[u8; 32]>,
    now: u64,
) -> std::result::Result<filament_id::DeviceCert, &'static str> {
    let nonce = data["nonce"].as_str().and_then(|h| hex::decode(h).ok()).ok_or("nonce missing")?;
    let nonce: [u8; 12] = nonce.as_slice().try_into().map_err(|_| "nonce is not 12 bytes")?;
    let sealed = data["sealed"].as_str().and_then(|h| hex::decode(h).ok()).ok_or("sealed body missing")?;
    let plain = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &nonce, &sealed)
        .map_err(|_| "seal does not open under this ceremony's key")?;
    let inner: Value = serde_json::from_slice(&plain).map_err(|_| "sealed body is not JSON")?;
    let cert = filament_id::DeviceCert::from_json(&inner["cert"]).ok_or("no certificate in it")?;
    cert.verify(now).map_err(|_| "certificate does not verify")?;
    let sig = inner["possession_sig"].as_str().and_then(|h| hex::decode(h).ok()).ok_or("possession signature missing")?;
    let sig: [u8; 64] = sig.as_slice().try_into().map_err(|_| "possession signature is not 64 bytes")?;
    // Session-bound: the MAC binds K, both DTLS fingerprints, caps and scope.
    let (my_fp, their_fp) = fps.ok_or("this link's fingerprints are not known")?;
    let (lo, hi) = filament_pair::sort_fps(my_fp, their_fp);
    let (_send, expect_dir) = filament_pair::confirm_dirs(my_fp, lo);
    let mac = filament_pair::confirm_mac(k, expect_dir, lo, hi, caps_canon, scope);
    let cmv: [u8; 32] = mac.as_slice().try_into().map_err(|_| "confirmation MAC is not 32 bytes")?;
    // Reconstruct cert_hash locally from parsed cert fields (never hash a
    // sender-framed blob). For the PAKE path receiver_device_pub MUST be zeros.
    let msg = filament_id::possession_msg(
        0x01,
        &cmv,
        scope,
        &filament_id::caps_digest(caps_canon),
        &filament_id::cert_hash(&cert),
        &cert.device_pub,
        &[0u8; 32],
    );
    filament_id::verify_possession_sig(&cert.device_pub, &msg, &sig)
        .map_err(|_| "possession signature does not verify for this session")?;
    // Anti-reflection, narrowed to device_pub (#41). LOAD-BEARING on this 0x01
    // (PAKE) path: receiver_device_pub is zeroed in the possession message, so
    // message binding does NOT carry the receiver identity, and THIS comparison
    // is the only thing preventing a reflection. Do not remove it as redundant.
    // A same-owner fleet device has a DIFFERENT device_pub under the same user
    // key, so it is correctly admitted. Fail closed without our own key.
    match own_dpub {
        Some(own) if own == cert.device_pub => Err("it is this device's own key, reflected back"),
        Some(_) => Ok(cert),
        None => Err("this device's own key could not be read, so a reflection cannot be ruled out"),
    }
}

/// Our sealed `identity-expose`: this device's certificate and a possession
/// signature over this ceremony's confirmation MAC, sealed under the PAKE key.
/// `sign` signs with the device key. Pure over its inputs; the caller builds it
/// once and every copy it sends is these bytes.
pub fn build_identity_expose(
    k: &[u8],
    my_fp: &str,
    their_fp: &str,
    caps_canon: &str,
    scope: u8,
    cert: &filament_id::DeviceCert,
    sign: &dyn Fn(&[u8]) -> Option<[u8; 64]>,
) -> Option<Value> {
    let cmv: [u8; 32] = filament_pair::our_confirm(k, my_fp, their_fp, caps_canon, scope).try_into().ok()?;
    let dpub = cert.device_pub;
    let pmsg = filament_id::possession_msg(
        0x01,
        &cmv,
        scope,
        &filament_id::caps_digest(caps_canon),
        &filament_id::cert_hash(cert),
        &dpub,
        &[0u8; 32],
    );
    let psig = sign(&pmsg)?;
    let inner = json!({"cert": cert.to_json(), "possession_sig": hex::encode(psig), "device_pub": hex::encode(dpub)});
    let (n, sealed) = filament_id::seal_plaintext(&filament_id::sealing_key_from_k(k), inner.to_string().as_bytes()).ok()?;
    Some(json!({"type": "identity-expose", "v": 2, "nonce": hex::encode(n), "sealed": hex::encode(sealed)}))
}

// PROTOCOL LITERAL: frozen, do not rename (sealed body of identity-expose-ack).
const EXPOSE_ACK_PLAIN: &str = "tunlion-identity-expose-ack-v1:";

/// The acknowledgement of the peer's `identity-expose` whose nonce is `of`,
/// sealed under this ceremony's key so only the peer can read it and the
/// server cannot make one up. Built once per pairing.
pub fn seal_expose_ack(k: &[u8], of: &str) -> Option<Value> {
    let (n, sealed) = filament_id::seal_plaintext(
        &filament_id::sealing_key_from_k(k),
        format!("{EXPOSE_ACK_PLAIN}{of}").as_bytes(),
    )
    .ok()?;
    Some(json!({
        "type": crate::expose::ACK_TYPE,
        "v": 1,
        "nonce": hex::encode(n),
        "sealed": hex::encode(sealed),
    }))
}

/// Open an `identity-expose-ack`: the nonce of the frame it acknowledges, or
/// `None` when it does not open under this ceremony's key.
pub fn open_expose_ack(k: &[u8], data: &Value) -> Option<String> {
    let nonce: [u8; 12] = hex::decode(data["nonce"].as_str()?).ok()?.as_slice().try_into().ok()?;
    let sealed = hex::decode(data["sealed"].as_str()?).ok()?;
    let plain = filament_id::open_sealed(&filament_id::sealing_key_from_k(k), &nonce, &sealed).ok()?;
    String::from_utf8(plain).ok()?.strip_prefix(EXPOSE_ACK_PLAIN).map(str::to_string)
}


#[cfg(test)]
pub(crate) fn confirm_pair(a: &mut Ceremony, a_fps: (&str, &str), b: &mut Ceremony, b_fps: (&str, &str)) {
    let (first, first_fps, second, second_fps) = if a.k().is_some() { (a, a_fps, b, b_fps) } else { (b, b_fps, a, a_fps) };
    let c1 = first.take_confirm_payload(first_fps.0, first_fps.1).expect("the encapsulating side confirms");
    assert!(matches!(second.on_signal(&c1, Some(second_fps)), Inbound::Consumed));
    let c2 = second.take_confirm_payload(second_fps.0, second_fps.1).expect("the ciphertext gave the other side its key");
    assert!(matches!(first.on_signal(&c2, Some(first_fps)), Inbound::Consumed));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two fresh ceremonies, the first on the ENCAPSULATING side (its element
    /// sorts higher): it can confirm as soon as it has the peer's element and
    /// key, while the second waits for its ciphertext. Roles come from random
    /// elements, so draw until they fall this way.
    fn enc_first(make_a: impl Fn() -> Ceremony, make_b: impl Fn() -> Ceremony) -> (Ceremony, Ceremony) {
        loop {
            let (a, b) = (make_a(), make_b());
            if a.element() > b.element() {
                return (a, b);
            }
        }
    }

    fn enc_dec(pw_a: &str, pw_b: &str, np: &str, caps: Vec<String>, scope: u8) -> (Ceremony, Ceremony) {
        enc_first(|| Ceremony::new(pw_a, np, caps.clone(), scope), || Ceremony::new(pw_b, np, caps.clone(), scope))
    }

    fn temporary_pair(binding: TemporaryBinding) -> (Ceremony, Ceremony) {
        let (mut a, mut b) = enc_first(
            || Ceremony::new_temporary("correct horse", "1234", binding.clone(), TemporaryRole::Host),
            || Ceremony::new_temporary("correct horse", "1234", binding.clone(), TemporaryRole::Recipient),
        );
        let am = a.take_msg_payload().unwrap(); let bm = b.take_msg_payload().unwrap();
        assert!(matches!(a.on_signal(&bm, None), Inbound::Consumed));
        assert!(matches!(b.on_signal(&am, None), Inbound::Consumed));
        let ac = a.take_confirm_payload("host-fp", "recipient-fp").unwrap();
        assert!(matches!(b.on_signal(&ac, Some(("recipient-fp", "host-fp"))), Inbound::Consumed));
        let bc = b.take_confirm_payload("recipient-fp", "host-fp").unwrap();
        assert!(matches!(a.on_signal(&bc, Some(("host-fp", "recipient-fp"))), Inbound::Consumed));
        assert!(a.secret().is_some()); assert_eq!(a.secret(), b.secret());
        (a,b)
    }

    /// proofs/temporary_access_vectors.json, made by an independent Python
    /// implementation and replayed by the web app: every byte a guest (CLI or
    /// browser) must reproduce to redeem a temporary-access code.
    #[cfg(feature = "dispatch")]
    #[test]
    fn temporary_access_vectors_match_the_independent_implementation() {
        use crate::access::{AccessError, AgreementSnapshot, AuthenticatedReview, Lifetime};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let v: Value = serde_json::from_str(include_str!("../../../../proofs/temporary_access_vectors.json")).unwrap();
        let hexv = |field: &str| hex::decode(v[field].as_str().unwrap()).unwrap();
        let arr32 = |field: &str| -> [u8; 32] { hexv(field).try_into().unwrap() };
        let arr64 = |field: &str| -> [u8; 64] { hexv(field).try_into().unwrap() };
        let host = Ed25519KeyPair::from_seed_unchecked(&arr32("host_seed")).unwrap();
        let guest = Ed25519KeyPair::from_seed_unchecked(&arr32("guest_seed")).unwrap();
        let (hp, gp): ([u8; 32], [u8; 32]) = (host.public_key().as_ref().try_into().unwrap(), guest.public_key().as_ref().try_into().unwrap());
        assert_eq!((hp, gp), (arr32("host_pub"), arr32("guest_pub")));
        // The binding, its JSON and the digest over the offer.
        let binding: TemporaryBinding = serde_json::from_value(v["binding"].clone()).unwrap();
        assert_eq!(serde_json::to_string(&binding).unwrap(), v["binding_json"].as_str().unwrap());
        let spec: crate::access::AccessSpec = serde_json::from_value(v["spec"].clone()).unwrap();
        let lifetime: Lifetime = serde_json::from_value(v["lifetime"].clone()).unwrap();
        let claim = v["claim_expires_at"].as_u64().unwrap();
        assert_eq!(binding.digest_for(&spec, lifetime, claim).unwrap().to_vec(), hexv("offer_digest"));
        assert_eq!(binding.host_peer, hp);
        // The PAKE caps and the role-bound confirmation canon.
        let (host_fp, guest_fp) = (v["host_fp"].as_str().unwrap(), v["guest_fp"].as_str().unwrap());
        let mut c = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Recipient);
        assert_eq!(c.caps_canon(), v["caps"].as_str().unwrap());
        assert_eq!(c.confirm_canon(guest_fp, host_fp), v["confirm_canon"].as_str().unwrap());
        let h = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host);
        assert_eq!(h.confirm_canon(host_fp, guest_fp), v["confirm_canon"].as_str().unwrap());
        // The session value and both possession messages.
        assert_eq!(temporary_session_value(v["secret"].as_str().unwrap()).unwrap().to_vec(), hexv("session_value"));
        c.secret = Some(v["secret"].as_str().unwrap().to_string());
        assert_eq!(c.temporary_possession_message(gp, hp).unwrap(), hexv("guest_possession"));
        let mut h = h;
        h.secret = Some(v["secret"].as_str().unwrap().to_string());
        assert_eq!(h.temporary_possession_message(hp, gp).unwrap(), hexv("host_possession"));
        assert_eq!(guest.sign(&hexv("guest_possession")).as_ref(), hexv("guest_possession_sig"));
        assert!(h.authenticate_temporary_peer(hp, gp, arr64("guest_possession_sig")).is_ok());
        assert!(c.authenticate_temporary_peer(gp, hp, arr64("host_possession_sig")).is_ok());
        // Denied arm: a proof made over another session's secret is refused,
        // and a ceremony holding that other secret refuses this session's proof.
        assert_eq!(h.authenticate_temporary_peer(hp, gp, arr64("other_session_possession_sig")).err(), Some(AccessError::InvalidProof));
        let mut other = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host);
        other.secret = Some(v["other_secret"].as_str().unwrap().to_string());
        assert_eq!(other.authenticate_temporary_peer(hp, gp, arr64("guest_possession_sig")).err(), Some(AccessError::InvalidProof));
        assert!(other.authenticate_temporary_peer(hp, gp, arr64("other_session_possession_sig")).is_ok());
        // The host-signed review and the guest's acceptance.
        let snapshot: AgreementSnapshot = serde_json::from_value(v["snapshot"].clone()).unwrap();
        let mut review_bytes = b"tunlion/access-review/v1\0".to_vec();
        review_bytes.extend(serde_json::to_vec(&snapshot).unwrap());
        assert_eq!(review_bytes, hexv("review"));
        let now = v["now"].as_u64().unwrap();
        let review = AuthenticatedReview::verify(&binding, snapshot.clone(), arr64("review_sig"), gp, now).unwrap();
        assert_eq!(review.acceptance_message().unwrap(), hexv("acceptance"));
        assert_eq!(guest.sign(&hexv("acceptance")).as_ref(), hexv("acceptance_sig"));
        // The review is refused once the time limit has passed.
        assert!(AuthenticatedReview::verify(&binding, snapshot.clone(), arr64("review_sig"), gp, now + 600).is_err());
        // Whether the shell is root's is signed: the same offer saying "as
        // root" matches neither the code nor the host's signature.
        let mut root = snapshot.clone();
        root.spec.shell_as_root = true;
        assert_eq!(AuthenticatedReview::verify(&binding, root.clone(), arr64("review_sig"), gp, now).err(), Some(AccessError::InvalidProof));
        // A revision that adds root: the host signs it, and the guest's
        // review shows it; the same signature over the revision without root
        // (or root flipped on afterwards) is refused.
        root.revision = 2;
        let mut signed = b"tunlion/access-review/v1\0".to_vec();
        signed.extend(serde_json::to_vec(&root).unwrap());
        let root_sig: [u8; 64] = host.sign(&signed).as_ref().try_into().unwrap();
        let mut stripped = root.clone();
        stripped.spec.shell_as_root = false;
        assert_eq!(review.review_revision(stripped, root_sig, now).err(), Some(AccessError::InvalidProof));
        let revised = review.review_revision(root, root_sig, now).unwrap();
        assert!(revised.snapshot().spec.shell_as_root, "a signed revision that adds root reaches the guest's review");
    }

    #[test]
    fn temporary_purpose_cannot_downgrade_or_swap_binding_or_roles() {
        let binding = TemporaryBinding::new([1;32], &crate::access::AccessSpec::default(), crate::access::Lifetime::UntilEnded, 100).unwrap();
        let mut temp = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host);
        let mut legacy = Ceremony::new("pw", "1234", pair_v2_caps(), 1);
        assert!(matches!(legacy.on_signal(&temp.msg_payload(), None), Inbound::Abort(_)));
        // The host derives nothing from an ordinary element and keeps waiting
        // for the same element with its purpose; any ordinary confirmation is
        // refused. A recipient never accepts an ordinary host element.
        assert!(matches!(temp.on_signal(&legacy.msg_payload(), None), Inbound::Consumed));
        assert!(!temp.has_k() && temp.secret().is_none() && temp.aborted.is_none());
        // `legacy_k` encapsulates, so it can confirm from the host's element alone.
        let (mut legacy_k, mut temp_k) = enc_first(
            || Ceremony::new("pw", "1234", pair_v2_caps(), 1),
            || Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host),
        );
        let mut plain_host = temp_k.msg_payload();
        for key in ["purpose", "access_binding", "access_role"] { plain_host.as_object_mut().unwrap().remove(key); }
        assert!(matches!(legacy_k.on_signal(&plain_host, None), Inbound::Consumed));
        let legacy_confirm = legacy_k.take_confirm_payload("b", "a").unwrap();
        assert!(matches!(temp_k.on_signal(&legacy_confirm, Some(("a", "b"))), Inbound::Abort(_)));
        let mut recipient_only = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Recipient);
        assert!(matches!(recipient_only.on_signal(&legacy.msg_payload(), None), Inbound::Abort(_)));
        // A claimer that opened with an ordinary element, then re-sent the SAME
        // element with the purpose: one SPAKE2 session, and it completes.
        let mut host = Ceremony::new_temporary("correct horse", "1234", binding.clone(), TemporaryRole::Host);
        let mut guest = Ceremony::new_temporary("correct horse", "1234", binding.clone(), TemporaryRole::Recipient);
        let mut plain = guest.msg_payload();
        for key in ["purpose", "access_binding", "access_role"] { plain.as_object_mut().unwrap().remove(key); }
        assert!(matches!(host.on_signal(&plain, None), Inbound::Consumed));
        assert!(!host.has_k());
        assert!(matches!(guest.on_signal(&host.msg_payload(), None), Inbound::Consumed));
        assert!(matches!(host.on_signal(&guest.msg_payload(), None), Inbound::Consumed));
        confirm_pair(&mut host, ("host-fp", "guest-fp"), &mut guest, ("guest-fp", "host-fp"));
        assert!(host.secret().is_some() && host.secret() == guest.secret());
        // One code, one guess: after an ordinary element, a DIFFERENT element
        // with the purpose is refused; so is a second, different purposeful
        // element. A copy of the same element is a re-send, never a guess.
        let other_guest = || Ceremony::new_temporary("wrong guess", "1234", binding.clone(), TemporaryRole::Recipient);
        let mut host = Ceremony::new_temporary("correct horse", "1234", binding.clone(), TemporaryRole::Host);
        assert!(matches!(host.on_signal(&plain, None), Inbound::Consumed));
        assert!(matches!(host.on_signal(&other_guest().msg_payload(), None), Inbound::Abort(_)));
        assert!(!host.has_k() && host.secret().is_none());
        let mut host = Ceremony::new_temporary("correct horse", "1234", binding.clone(), TemporaryRole::Host);
        assert!(matches!(host.on_signal(&guest.msg_payload(), None), Inbound::Consumed));
        assert!(matches!(host.on_signal(&guest.msg_payload(), None), Inbound::Consumed));
        assert!(matches!(host.on_signal(&other_guest().msg_payload(), None), Inbound::Abort(_)));
        let mut host = Ceremony::new_temporary("correct horse", "1234", binding.clone(), TemporaryRole::Host);
        let mut second_plain = other_guest().msg_payload();
        for key in ["purpose", "access_binding", "access_role"] { second_plain.as_object_mut().unwrap().remove(key); }
        assert!(matches!(host.on_signal(&plain, None), Inbound::Consumed));
        assert!(matches!(host.on_signal(&second_plain, None), Inbound::Abort(_)));
        let mut other = binding.clone(); other.revision += 1;
        let mut host = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host);
        let recipient = Ceremony::new_temporary("pw", "1234", other, TemporaryRole::Recipient);
        assert!(matches!(host.on_signal(&recipient.msg_payload(), None), Inbound::Abort(_)));
        let mut host = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host);
        let same_role = Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host);
        assert!(matches!(host.on_signal(&same_role.msg_payload(), None), Inbound::Abort(_)));
        // Rewriting the unsigned role marker cannot bypass authenticated role mapping.
        // `b` encapsulates, so it can confirm from `a`'s element alone.
        let (mut b, mut a) = enc_first(
            || Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host),
            || Ceremony::new_temporary("pw", "1234", binding.clone(), TemporaryRole::Host),
        );
        let mut am = a.msg_payload(); let mut bm = b.msg_payload();
        am["access_role"] = json!("recipient"); bm["access_role"] = json!("recipient");
        a.on_signal(&bm, None); b.on_signal(&am, None);
        let mut confirm = b.take_confirm_payload("b", "a").unwrap(); confirm["access_role"] = json!("recipient");
        assert!(matches!(a.on_signal(&confirm, Some(("a", "b"))), Inbound::Abort(_)));
        assert!(a.secret().is_none());
    }

    #[test]
    fn real_two_party_temporary_pake_possession_full_review_acceptance_and_end() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use crate::access::{AccessSpec, AgreementEngine, AccessError, Lifetime, ServiceAccess, ServiceProtocol};
        let make_key = || {
            let bytes = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
            Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap()
        };
        let host = make_key(); let recipient = make_key();
        let hp: [u8;32] = host.public_key().as_ref().try_into().unwrap();
        let rp: [u8;32] = recipient.public_key().as_ref().try_into().unwrap();
        let spec = AccessSpec { services: vec![ServiceAccess { id: "web".into(), target: "127.0.0.1:8080".parse().unwrap(), protocol: ServiceProtocol::Tcp }], ..AccessSpec::default() };
        let binding = TemporaryBinding::new(hp, &spec, Lifetime::UntilEnded, 100).unwrap();
        let (a,b) = temporary_pair(binding.clone());
        let (different_session, _) = temporary_pair(binding.clone());
        let recipient_msg = b.temporary_possession_message(rp, hp).unwrap();
        let recipient_sig: [u8;64] = recipient.sign(&recipient_msg).as_ref().try_into().unwrap();
        let proven_recipient = a.authenticate_temporary_peer(hp, rp, recipient_sig).unwrap();
        assert_eq!(different_session.authenticate_temporary_peer(hp, rp, recipient_sig).err(), Some(AccessError::InvalidProof));
        assert_eq!(a.authenticate_temporary_peer(hp, hp, recipient_sig).err(), Some(AccessError::InvalidProof));
        let host_msg = a.temporary_possession_message(hp, rp).unwrap();
        let host_sig = host.sign(&host_msg).as_ref().try_into().unwrap();
        assert_eq!(b.authenticate_temporary_peer(rp, hp, host_sig).unwrap().public_key(), hp);
        let engine = AgreementEngine::new(hp, Vec::new());
        let s = engine.offer_bound(proven_recipient, &binding, "existing-hostname", spec.clone(), Lifetime::UntilEnded, 100, 10).unwrap();
        assert_eq!(engine.offer_bound(proven_recipient, &binding, "existing-hostname", spec, Lifetime::UntilEnded, 100, 10).err(), Some(AccessError::InvalidProof));
        let review_sig = host.sign(&engine.review_message(&s.id, 1, 10).unwrap()).as_ref().try_into().unwrap();
        let review = b.review_temporary_offer(s.clone(), review_sig, rp, 10).unwrap();
        assert_eq!(review.snapshot(), &s);
        let mut altered = s.clone(); altered.spec.shell = true;
        assert!(b.review_temporary_offer(altered, review_sig, rp, 10).is_err());
        let signature = recipient.sign(&review.acceptance_message().unwrap()).as_ref().try_into().unwrap();
        engine.accept(&s.id, 1, proven_recipient, signature, 10).unwrap();
        engine.end(&s.id, 11).unwrap();
        assert_eq!(engine.accept(&s.id, 1, proven_recipient, signature, 12).err(), Some(AccessError::Ended));
    }

    fn fps_for(a_is_lo: bool) -> ((&'static str, &'static str), (&'static str, &'static str)) {
        // Distinct fingerprints; each side passes (mine, theirs).
        let a = "SHA-256 AA:BB:CC";
        let b = "SHA-256 DD:EE:FF";
        if a_is_lo {
            ((a, b), (b, a))
        } else {
            ((a, b), (b, a))
        }
    }

    // Run a full two-party ceremony in process and return both outcomes.
    // Scope is MANDATORY: for plain pair (device-to-device) both sides use
    // Device-scoped (0x01), derived from the fixed convention for pair.
    // Scope byte is read from the authenticated token, not a local guess.
    fn run_pair(pw_a: &str, pw_b: &str, np: &str) -> (Ceremony, Ceremony) {
        // Fixed convention for plain pair: Device-scoped (device-to-device).
        // Both sides derive scope from the authenticated token, so honest ends match.
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec(pw_a, pw_b, np, pair_v2_caps(), scope);
        let ((a_mine, a_theirs), (b_mine, b_theirs)) = fps_for(true);

        // Exchange elements.
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        assert!(matches!(b.on_signal(&a_msg, None), Inbound::Consumed));
        assert!(matches!(a.on_signal(&b_msg, None), Inbound::Consumed));
        assert!(a.has_k() && b.has_k());

        // Exchange confirms (each binds its OWN fingerprint view). The
        // decapsulating side has no session key until the encapsulating
        // side's confirmation brings the ciphertext.
        assert!(b.take_confirm_payload(b_mine, b_theirs).is_none(), "no key before the ciphertext");
        let a_conf = a.take_confirm_payload(a_mine, a_theirs).unwrap();
        assert!(a_conf["ct"].is_string(), "the encapsulating side's confirmation carries the ciphertext");
        let _ = b.on_signal(&a_conf, Some((b_mine, b_theirs)));
        if let Some(b_conf) = b.take_confirm_payload(b_mine, b_theirs) {
            let _ = a.on_signal(&b_conf, Some((a_mine, a_theirs)));
        }
        (a, b)
    }

    #[test]
    fn honest_ceremony_agrees_same_secret() {
        let (a, b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.secret().is_some(), "A agreed a secret");
        assert!(b.secret().is_some(), "B agreed a secret");
        assert_eq!(a.secret(), b.secret(), "both sides agree the SAME secret");
        assert_eq!(a.secret().unwrap().len(), 64);
        assert!(a.aborted().is_none() && b.aborted().is_none());
    }

    /// A wrong code: the decapsulating side's check fails first and it never
    /// confirms. It hands back one refusal frame, and the encapsulating side
    /// ends on it with the wrong-code sentence instead of waiting out its
    /// deadline. Both password orders.
    #[test]
    fn a_wrong_code_reaches_the_encapsulating_side_as_a_refusal() {
        for (pa, pb) in [("brave-otter", "tidy-walrus"), ("tidy-walrus", "brave-otter")] {
            let (mut a, mut b) = run_pair(pa, pb, "314");
            assert!(b.aborted().is_some(), "the decapsulating side refused");
            assert!(a.aborted().is_none(), "the encapsulating side is still waiting");
            let refusal = b.take_refusal().expect("a refusal for the peer");
            assert_eq!(refusal["type"], "pake-refused");
            assert!(b.take_refusal().is_none(), "sent once");
            match a.on_signal(&refusal, None) {
                Inbound::Abort(why) => assert_eq!(why, PEER_REFUSED),
                other => panic!("expected the refusal, got {other:?}"),
            }
            assert!(a.secret().is_none() && b.secret().is_none());
        }
    }

    /// A settled ceremony keeps its outcome: neither a refusal nor a stray
    /// old-version frame after confirmation aborts it.
    #[test]
    fn a_settled_ceremony_ignores_a_late_refusal_or_old_frame() {
        let (mut a, mut b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.secret().is_some() && b.secret().is_some());
        assert!(b.take_refusal().is_none(), "an honest run refuses nothing");
        let late = json!({ "type": "pake-refused", "v": PAKE_VERSION, "np": "314" });
        assert!(matches!(a.on_signal(&late, None), Inbound::Consumed));
        let old = json!({ "type": "pake-confirm", "v": 2, "np": "314", "mac": "x" });
        assert!(matches!(a.on_signal(&old, None), Inbound::Consumed));
        assert!(a.aborted().is_none() && a.secret().is_some());
    }

    /// A refusal before this side holds K can come from anyone (no peer could
    /// have checked a confirmation yet): it changes nothing.
    #[test]
    fn a_refusal_before_k_changes_nothing() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, _b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let early = json!({ "type": "pake-refused", "v": PAKE_VERSION, "np": "314" });
        assert!(matches!(a.on_signal(&early, None), Inbound::Consumed));
        assert!(a.aborted().is_none() && !a.has_k());
    }

    #[test]
    fn wrong_password_aborts_no_secret() {
        let (a, b) = run_pair("brave-otter", "tidy-walrus", "314");
        // Different passwords -> different K -> confirmation fails on both sides.
        assert!(a.secret().is_none(), "A agrees nothing on a wrong code");
        assert!(b.secret().is_none(), "B agrees nothing on a wrong code");
        assert!(a.aborted().is_some() || b.aborted().is_some());
    }

    #[test]
    fn fingerprint_mismatch_aborts() {
        // A server-substituted DTLS cert => the two sides see different peer
        // fingerprints => confirmation MAC fails => abort, no secret.
        // Scope: fixed convention Device-scoped for plain pair, derived from token.
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        // A's view: own=AA, peer=MITM_A. B's view: own=BB, peer=MITM_B.
        let a_conf = a.take_confirm_payload("SHA-256 AA", "SHA-256 MITM-A").unwrap();
        let r = b.on_signal(&a_conf, Some(("SHA-256 BB", "SHA-256 MITM-B")));
        assert!(matches!(r, Inbound::Abort(_)));
        assert!(b.secret().is_none());
    }

    #[test]
    fn confirm_before_key_exchange_aborts() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let stray = json!({ "type": "pake-confirm", "v": PAKE_VERSION, "mac": b64_encode(&[0u8; 32]), "caps": ["transfer"] });
        let r = a.on_signal(&stray, Some(("SHA-256 AA", "SHA-256 BB")));
        assert!(matches!(r, Inbound::Abort(_)));
    }

    #[test]
    fn non_pake_signal_is_ignored() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let sdp = json!({ "type": "description", "description": { "type": "offer" } });
        assert!(matches!(a.on_signal(&sdp, None), Inbound::Ignored));
    }


    #[test]
    fn b64_roundtrips() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data);
        }
    }

    // ---- Gate #2 (server-can't-derive): NEGATIVE security test ----
    // A relay/MITM that does NOT know the password cannot derive K and cannot
    // silently substitute its own key. It runs its own SPAKE2 under a WRONG
    // password, injects its element toward A, and the confirmation MAC MUST
    // fail on A's side, agreeing ZERO secret. Per the ledger rule, an auth
    // feature is VERIFIED only if this negative test exists.
    #[test]
    fn gate2_spake2_substitution_detected() {
        // Honest A and B with the same password. A fake relay (C) does NOT know
        // the password; it guesses wrong and substitutes ITS element for B's
        // when forwarding to A. A must detect the tampering and abort.
        let pw_a = "brave-otter";
        let np = "314";
        let caps = pair_v2_caps();
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new(pw_a, np, caps.clone(), scope);
        let mut b = Ceremony::new(pw_a, np, caps.clone(), scope);
        // The fake relay C runs its own SPAKE2 with a GUESSED password.
        let relay_pw = "tidy-walrus"; // wrong password
        // A must be the encapsulating side against the relay to confirm at all
        // (otherwise it waits for a ciphertext and never sends a MAC).
        let mut relay = loop {
            let relay = Ceremony::new(relay_pw, np, caps.clone(), scope);
            if relay.element() < a.element() {
                break relay;
            }
        };

        // A sends its element; relay receives it for forwarding.
        let a_msg = a.take_msg_payload().unwrap();
        // B sends its element; relay intercepts it.
        let b_msg = b.take_msg_payload().unwrap();
        // Relay sends its OWN element (under wrong password) to A.
        let relay_msg = relay.take_msg_payload().unwrap();

        // A receives the relay's (forged) element instead of B's.
        assert!(matches!(a.on_signal(&relay_msg, None), Inbound::Consumed));
        assert!(a.has_k(), "A derived K from the forged element (different K)");

        // B receives A's element honestly.
        assert!(matches!(b.on_signal(&a_msg, None), Inbound::Consumed));
        assert!(b.has_k(), "B derived K from A's element");

        // Now the confirmation step. Both sides have different K.
        let a_conf = a.take_confirm_payload("SHA-256 A", "SHA-256 MITM").unwrap();
        // B verifies A's confirm under B's OWN K. Since K differs, it MUST fail.
        let r = b.on_signal(&a_conf, Some(("SHA-256 B", "SHA-256 A")));
        // The MITM substitution must be DETECTED: confirmation fails.
        assert!(matches!(r, Inbound::Abort(_)), "Gate #2 BROKEN: MITM substitution undetected, {r:?}");
        assert!(b.secret().is_none(), "Gate #2 BROKEN: B agreed a secret despite MITM");
        assert!(b.aborted().is_some(), "Gate #2: confirmed abort flag is set");
        // A also has no secret (the relay never completed the ceremony).
        assert!(a.secret().is_none(), "Gate #2: A agreed nothing (ceremony incomplete)");
    }

    // ---- Gate #2b: relay cannot derive the password from relayed bytes ----
    // The password NEVER appears in any relayed payload (spec gate:relay-blind).
    #[test]
    fn gate2b_password_never_in_relayed_payloads() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        // The password "brave-otter" must not appear in either payload.
        for payload in &[&a_msg, &b_msg] {
            let s = serde_json::to_string(payload).unwrap();
            assert!(!s.contains("brave-otter"), "Gate #2b BROKEN: password leaked in payload: {s}");
        }
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload("SHA-256 A", "SHA-256 B").unwrap();
        b.on_signal(&a_conf, Some(("SHA-256 B", "SHA-256 A")));
        let b_conf = b.take_confirm_payload("SHA-256 B", "SHA-256 A").unwrap();
        for payload in &[&a_conf, &b_conf] {
            let s = serde_json::to_string(payload).unwrap();
            assert!(!s.contains("brave-otter"), "Gate #2b BROKEN: password leaked in confirm payload: {s}");
        }
    }

    #[test]
    fn scope_downgrade_detected() {
        let pw = "brave-otter";
        let np = "314";
        let caps = pair_v2_caps();
        let scope_user = filament_id::IntroScope::User.to_byte();
        let scope_device = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = loop {
            let a = Ceremony::new(pw, np, caps.clone(), scope_user);
            let b = Ceremony::new(pw, np, caps.clone(), scope_device);
            if a.element() > b.element() {
                break (a, b);
            }
        };
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload("SHA-256 AA", "SHA-256 BB").unwrap();
        let r = b.on_signal(&a_conf, Some(("SHA-256 BB", "SHA-256 AA")));
        assert!(matches!(r, Inbound::Abort(_)), "scope downgrade must be detected");
        assert!(b.secret().is_none());
    }

    // Two concurrent codes on one device share a room. Every payload names its
    // nameplate, so a peer can tell another code's ceremony from its own
    // without running it (the concurrent-send defect: a receiver of code 1
    // handshook with code 2's sender, which then refused its own transfer).
    #[test]
    fn a_bystander_bound_at_link_up_gives_way_to_the_real_partner() {
        // Bound to a bystander; the creator's element names our nameplate.
        assert_eq!(partner_for(Some("desk"), "phone", true, Some(true), false), Partner::Switch);
        // The same from the peer we are bound to.
        assert_eq!(partner_for(Some("phone"), "phone", true, Some(true), false), Partner::Ours);
        // Another code's ceremony never feeds ours.
        assert_eq!(partner_for(Some("phone"), "other", true, Some(false), false), Partner::Ignore);
        assert_eq!(partner_for(None, "other", true, Some(false), false), Partner::Ignore);
        // Once K is derived the ceremony is committed.
        assert_eq!(partner_for(Some("phone"), "desk", true, Some(true), true), Partner::Ignore);
        // A confirm from someone else is never a reason to switch.
        assert_eq!(partner_for(Some("phone"), "desk", false, Some(true), false), Partner::Ignore);
        // Nobody bound yet: the first speaker is ours (old untagged peers too).
        assert_eq!(partner_for(None, "phone", true, None, false), Partner::Ours);
        // Re-arming our element works only before K.
        let (mut a, mut b) = (
            Ceremony::new("pw", "314", pair_v2_caps(), 1),
            Ceremony::new("pw", "314", pair_v2_caps(), 1),
        );
        assert!(a.take_msg_payload().is_some());
        assert!(a.take_msg_payload().is_none());
        assert!(a.rearm_msg());
        assert!(a.take_msg_payload().is_some());
        let bm = b.take_msg_payload().unwrap();
        a.on_signal(&bm, None);
        assert!(!a.rearm_msg());
    }

    #[test]
    fn payloads_name_their_nameplate() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        assert_eq!(addressed_to(&a_msg, "314"), Some(true));
        assert_eq!(addressed_to(&a_msg, "2718"), Some(false));
        assert_eq!(addressed_to(&json!({"type": "pake-msg"}), "314"), None);
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let conf = a.take_confirm_payload("SHA-256 A", "SHA-256 B").unwrap();
        assert_eq!(addressed_to(&conf, "314"), Some(true));
        assert_eq!(addressed_to(&conf, "999"), Some(false));
        // A restart on a fresh nameplate re-tags.
        let mut c = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        c.restart("brave-otter", "4242");
        let c_msg = c.take_msg_payload().unwrap();
        assert_eq!(addressed_to(&c_msg, "4242"), Some(true));
        assert_eq!(addressed_to(&c_msg, "314"), Some(false));
    }

    /// Two CLIs tell each other they can go direct; a browser's payloads carry
    /// no `direct` field, so a CLI facing one keeps the WebRTC link.
    #[test]
    fn only_a_peer_that_says_so_is_promoted_to_direct() {
        let (a, b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.peer_supports_direct() && b.peer_supports_direct());

        let scope = filament_id::IntroScope::Device.to_byte();
        let mut cli = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut browser_side = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut from_browser = browser_side.take_msg_payload().unwrap();
        from_browser.as_object_mut().unwrap().remove("direct");
        assert!(matches!(cli.on_signal(&from_browser, None), Inbound::Consumed));
        assert!(!cli.peer_supports_direct());
    }

    /// A `pake-msg` lost in the relay leaves the peer deriving K from our
    /// confirmation's element. The direct/handoff advertisement must ride that
    /// frame too, or the peer never races and the promotion is skipped.
    #[test]
    fn the_direct_advertisement_rides_the_confirmation_when_the_element_is_lost() {
        // `b` encapsulates, so it confirms from `a`'s element alone.
        let (mut b, mut a) = honest();
        let am = a.take_msg_payload().unwrap();
        // `b`'s element never reaches `a`: the relay lost that frame.
        assert!(matches!(b.on_signal(&am, None), Inbound::Consumed));
        assert!(!a.peer_supports_direct() && !a.peer_supports_handoff());
        let bc = b.take_confirm_payload(B_FPS.0, B_FPS.1).unwrap();
        assert_eq!(bc["direct"], json!(true), "the confirmation carries the advertisement");
        assert_eq!(bc["handoff"], json!(1));
        assert!(matches!(a.on_signal(&bc, Some(A_FPS)), Inbound::Consumed));
        assert!(a.secret().is_some(), "K came from the confirmation's element");
        assert!(a.peer_supports_direct(), "direct is known without the element frame");
        assert!(a.peer_supports_handoff(), "handoff is known without the element frame");
    }

    // ---- C30: the ceremony over a relay that loses or repeats frames --------

    #[derive(Clone, Copy, PartialEq)]
    enum Fate {
        Deliver,
        Drop,
        Twice,
    }

    const A_FPS: (&str, &str) = ("SHA-256 AA", "SHA-256 BB");
    const B_FPS: (&str, &str) = ("SHA-256 BB", "SHA-256 AA");

    /// Drive two ceremonies the way the event loops do (each tick: take our
    /// element, then our confirmation; deliver what the relay lets through;
    /// relay any `Reply` back), in REAL time on a 10 ms tick, until both settle
    /// or `bound` passes. `fate(side, kind, n)` decides the n-th (1-based) copy
    /// of `kind` sent by `side`. Uses only the drivers' API, so it runs the
    /// same against a build without re-sends. Returns the elapsed time and
    /// every payload each side put on the wire.
    fn run_lossy(
        a: &mut Ceremony,
        b: &mut Ceremony,
        fate: impl Fn(char, &str, usize) -> Fate,
        bound: std::time::Duration,
    ) -> (std::time::Duration, Vec<Value>, Vec<Value>) {
        let started = filament_transport::clock::Instant::now();
        let mut wire: (Vec<Value>, Vec<Value>) = (Vec::new(), Vec::new());
        let mut counts = std::collections::HashMap::<(char, String), usize>::new();
        let mut queue: std::collections::VecDeque<(char, Value)> = Default::default();
        let mut send = |side: char, v: Value, queue: &mut std::collections::VecDeque<(char, Value)>, wire: &mut (Vec<Value>, Vec<Value>)| {
            let kind = v["type"].as_str().unwrap_or("").to_string();
            let n = counts.entry((side, kind.clone())).or_default();
            *n += 1;
            if side == 'a' { wire.0.push(v.clone()) } else { wire.1.push(v.clone()) }
            match fate(side, &kind, *n) {
                Fate::Drop => {}
                Fate::Deliver => queue.push_back((side, v)),
                Fate::Twice => {
                    queue.push_back((side, v.clone()));
                    queue.push_back((side, v));
                }
            }
        };
        let settled = |c: &Ceremony| c.secret().is_some() || c.aborted().is_some();
        loop {
            for (side, c, fps) in [('a', &mut *a, A_FPS), ('b', &mut *b, B_FPS)] {
                if let Some(v) = c.take_msg_payload() {
                    send(side, v, &mut queue, &mut wire);
                }
                if c.has_k() {
                    if let Some(v) = c.take_confirm_payload(fps.0, fps.1) {
                        send(side, v, &mut queue, &mut wire);
                    }
                }
            }
            while let Some((from, v)) = queue.pop_front() {
                let (to, side, fps) = if from == 'a' { (&mut *b, 'b', B_FPS) } else { (&mut *a, 'a', A_FPS) };
                if let Inbound::Reply(r) = to.on_signal(&v, Some(fps)) {
                    send(side, r, &mut queue, &mut wire);
                }
            }
            if (settled(a) && settled(b)) || started.elapsed() > bound {
                return (started.elapsed(), wire.0, wire.1);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// A link replaced mid-ceremony (a stuck-attempt rebuild on a relayed
    /// path): the peer's confirmation made for the OLD link arrives after
    /// this side moved to the new one. It is a stale copy from a peer that
    /// holds K, never a wrong code: ignored, and the copy for the new link
    /// confirms. A MAC that verifies for no link of ours still refuses. Both
    /// KEM roles: the decapsulating side gets its key from the stale copy's
    /// ciphertext and still tells it from a wrong code.
    #[test]
    fn a_confirmation_for_a_replaced_link_is_ignored_not_a_wrong_code() {
        const A_OLD: (&str, &str) = ("SHA-256 A0", "SHA-256 B0");
        const B_OLD: (&str, &str) = ("SHA-256 B0", "SHA-256 A0");
        // `a` encapsulates: it receives `b`'s confirmation for the old link.
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        // Both confirm on the first link, then the link is rebuilt.
        let a_old_conf = a.take_confirm_payload(A_OLD.0, A_OLD.1).unwrap();
        assert!(matches!(b.on_signal(&a_old_conf, Some(B_OLD)), Inbound::Consumed));
        let b_old_conf = b.take_confirm_payload(B_OLD.0, B_OLD.1).unwrap();
        // A now runs on the new link; B's copy for the old one arrives.
        assert!(matches!(a.on_signal(&b_old_conf, Some(A_FPS)), Inbound::Consumed));
        assert!(a.secret().is_none() && a.aborted().is_none(), "a stale copy is not a wrong code");
        assert_eq!(a.stale_confirms(), 1);
        // B re-sends for the new link: confirmed.
        let b_new_conf = b.confirm_payload(B_FPS.0, B_FPS.1).unwrap();
        assert!(matches!(a.on_signal(&b_new_conf, Some(A_FPS)), Inbound::Consumed));
        assert!(a.secret().is_some());

        // `b` decapsulates: it ran on the old link before it had its key, and
        // `a`'s confirmation for that link (with the ciphertext) arrives on the new one.
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        assert!(b.take_confirm_payload(B_OLD.0, B_OLD.1).is_none(), "no key before the ciphertext");
        let a_old_conf = a.take_confirm_payload(A_OLD.0, A_OLD.1).unwrap();
        assert!(matches!(b.on_signal(&a_old_conf, Some(B_FPS)), Inbound::Consumed));
        assert!(b.k().is_some(), "the stale copy's ciphertext still gives the key");
        assert!(b.secret().is_none() && b.aborted().is_none(), "a stale copy is not a wrong code");
        assert_eq!(b.stale_confirms(), 1);
        let a_new_conf = a.confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        assert!(matches!(b.on_signal(&a_new_conf, Some(B_FPS)), Inbound::Consumed));
        assert!(b.secret().is_some());
        assert_eq!(a.k(), b.k());

        // Control: a MAC made for a link this side never ran on still refuses.
        let (mut c, mut d) = honest();
        let c_msg = c.take_msg_payload().unwrap();
        let d_msg = d.take_msg_payload().unwrap();
        d.on_signal(&c_msg, None);
        c.on_signal(&d_msg, None);
        let c_conf = c.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        assert!(matches!(d.on_signal(&c_conf, Some(B_FPS)), Inbound::Consumed));
        let d_other = d.confirm_payload("SHA-256 B9", "SHA-256 A9").unwrap();
        assert!(matches!(c.on_signal(&d_other, Some(A_FPS)), Inbound::Abort(_)));
        assert!(c.secret().is_none() && c.aborted().is_some());
    }

    /// `a` encapsulates, `b` decapsulates (see `enc_dec`).
    fn honest() -> (Ceremony, Ceremony) {
        let scope = filament_id::IntroScope::Device.to_byte();
        enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope)
    }

    /// The observed hang: each ceremony message went out exactly once, so one
    /// lost relay frame left both sides waiting out the 60 s budget. Losing the
    /// FIRST copy of every message (both elements, both confirmations) must
    /// still confirm, in well under 3 s.
    #[test]
    fn losing_the_first_copy_of_every_ceremony_message_still_confirms_fast() {
        let (mut a, mut b) = honest();
        let (took, _, _) = run_lossy(
            &mut a,
            &mut b,
            |_, _, n| if n == 1 { Fate::Drop } else { Fate::Deliver },
            std::time::Duration::from_secs(3),
        );
        eprintln!("first copies lost: settled after {took:?}");
        assert!(a.aborted().is_none() && b.aborted().is_none(), "{:?} {:?}", a.aborted(), b.aborted());
        assert!(a.secret().is_some() && b.secret().is_some(), "no confirmation within {took:?}");
        assert_eq!(a.secret(), b.secret());
        assert!(took < std::time::Duration::from_secs(3), "took {took:?}");
    }

    /// One side's element lost, the other's delivered: the side that derived K
    /// confirms, and that confirmation reaches a peer that has no K yet. It
    /// carries the element, so the peer derives K from it instead of refusing.
    #[test]
    fn a_lost_element_is_carried_by_the_confirmation() {
        let (mut a, mut b) = honest();
        let (took, _, _) = run_lossy(
            &mut a,
            &mut b,
            |side, kind, n| if side == 'a' && kind == "pake-msg" && n == 1 { Fate::Drop } else { Fate::Deliver },
            std::time::Duration::from_secs(3),
        );
        assert!(b.aborted().is_none(), "b refused: {:?}", b.aborted());
        assert!(a.secret().is_some() && a.secret() == b.secret(), "no confirmation within {took:?}");
    }

    /// Our confirmation lost AFTER we verified the peer's: we have stopped
    /// re-sending, so the peer's re-sent confirmation must be answered.
    #[test]
    fn a_confirmed_side_answers_the_peers_resent_confirmation() {
        let (mut a, mut b) = honest();
        let (took, _, wire_b) = run_lossy(
            &mut a,
            &mut b,
            |side, kind, n| if side == 'b' && kind == "pake-confirm" && n == 1 { Fate::Drop } else { Fate::Deliver },
            std::time::Duration::from_secs(3),
        );
        assert!(a.secret().is_some() && a.secret() == b.secret(), "no confirmation within {took:?}");
        assert!(
            wire_b.iter().any(|v| v["answer"].as_bool() == Some(true)),
            "b answered a's re-sent confirmation"
        );
    }

    /// Every frame delivered twice: idempotent on both sides, one K, no abort,
    /// and a copy is never counted as a second attempt.
    #[test]
    fn duplicated_ceremony_messages_are_idempotent() {
        let (mut a, mut b) = honest();
        let (_, wire_a, wire_b) = run_lossy(&mut a, &mut b, |_, _, _| Fate::Twice, std::time::Duration::from_secs(3));
        assert!(a.aborted().is_none() && b.aborted().is_none());
        assert!(a.secret().is_some() && a.secret() == b.secret());

        let k = b.k().cloned();
        let secret = b.secret().cloned();
        let a_msg = wire_a.iter().find(|v| v["type"] == "pake-msg").unwrap().clone();
        let a_conf = wire_a.iter().find(|v| v["type"] == "pake-confirm" && v.get("answer").is_none()).unwrap().clone();
        // `b` decapsulates: with every frame doubled, its first confirmation
        // can be the answer to `a`'s second copy.
        let b_conf = wire_b.iter().find(|v| v["type"] == "pake-confirm").unwrap().clone();
        // A re-sent element after K changes nothing.
        assert!(matches!(b.on_signal(&a_msg, Some(B_FPS)), Inbound::Consumed));
        assert_eq!(b.k().cloned(), k);
        // A re-sent confirmation is answered with our same confirmation, marked.
        let Inbound::Reply(answer) = b.on_signal(&a_conf, Some(B_FPS)) else { panic!("no answer") };
        assert_eq!(answer["mac"], b_conf["mac"]);
        assert_eq!(answer["answer"], json!(true));
        assert_eq!(b.secret().cloned(), secret);
        // An answer is never answered: two confirmed sides do not ping-pong.
        assert!(matches!(a.on_signal(&answer, Some(A_FPS)), Inbound::Consumed));
        // A copy that does not verify (an old link's fingerprints) is not a
        // second attempt: it neither refuses nor re-agrees the ceremony.
        assert!(matches!(b.on_signal(&a_conf, Some(("SHA-256 BB", "SHA-256 OLD"))), Inbound::Consumed));
        assert_eq!(b.secret().cloned(), secret);
        assert!(b.aborted().is_none());
    }

    /// A re-send is the SAME element on the documented backoff (never a fresh
    /// SPAKE2 session per retry, which would hand an attacker another guess),
    /// and re-sends stop once the ceremony is refused.
    #[test]
    fn resends_repeat_the_same_element_on_backoff_and_stop_when_refused() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let mut a = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let t0 = Instant::now();
        let first = a.take_msg_payload_at(t0).unwrap();
        let ms = |n: u64| t0 + std::time::Duration::from_millis(n);
        assert!(a.take_msg_payload_at(ms(249)).is_none());
        let mut at = Vec::new();
        for t in (250..=6000).step_by(10) {
            if let Some(v) = a.take_msg_payload_at(ms(t)) {
                assert_eq!(v, first, "every copy is the same element");
                at.push(t);
            }
        }
        assert_eq!(at, vec![250, 750, 1750, 3750, 5750]);

        // Wrong code: the confirmation fails once, the ceremony is refused, and
        // nothing more goes out however long the loop keeps ticking.
        // `b` encapsulates (its element sorts higher), so `a` has no key and
        // cannot confirm until `b`'s confirmation brings the ciphertext.
        let mut b = loop {
            let b = Ceremony::new("brave-ottar", "314", pair_v2_caps(), scope);
            if b.element() > a.element() {
                break b;
            }
        };
        let b_msg = b.take_msg_payload_at(t0).unwrap();
        assert!(matches!(a.on_signal(&b_msg, None), Inbound::Consumed));
        assert!(matches!(b.on_signal(&first, None), Inbound::Consumed));
        assert!(a.take_confirm_payload_at(A_FPS.0, A_FPS.1, ms(6000)).is_none());
        let b_conf = b.take_confirm_payload_at(B_FPS.0, B_FPS.1, ms(6000)).unwrap();
        assert!(matches!(a.on_signal(&b_conf, Some(A_FPS)), Inbound::Abort(_)));
        assert!(matches!(a.on_signal(&b_conf, Some(A_FPS)), Inbound::Abort(_)), "a copy cannot rescue it");
        assert!(a.secret().is_none());
        for t in (6000..=20000).step_by(10) {
            assert!(a.take_msg_payload_at(ms(t)).is_none());
            assert!(a.take_confirm_payload_at(A_FPS.0, A_FPS.1, ms(t)).is_none());
        }
    }

    /// A confirmation that arrives before this link's fingerprints are known
    /// verifies nothing and refuses nothing: a later copy is checked.
    #[test]
    fn a_confirmation_before_fingerprints_waits_for_a_copy() {
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        assert!(matches!(b.on_signal(&a_conf, None), Inbound::Consumed));
        assert!(b.secret().is_none() && b.aborted().is_none());
        assert!(matches!(b.on_signal(&a_conf, Some(B_FPS)), Inbound::Consumed));
        assert!(b.secret().is_some());
    }

    /// Two current CLIs advertise the make-before-break handoff. A 0.9.1 CLI
    /// sends `direct` but no `handoff` (its payload, byte for byte, minus the
    /// new field): facing it, the promotion must behave the old way.
    #[test]
    fn only_a_peer_that_advertises_handoff_is_handed_off() {
        let (a, b) = run_pair("brave-otter", "brave-otter", "314");
        assert!(a.peer_supports_handoff() && b.peer_supports_handoff());

        let scope = filament_id::IntroScope::Device.to_byte();
        let mut new_cli = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut old_side = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut from_old = old_side.take_msg_payload().unwrap();
        assert_eq!(from_old["handoff"], json!(1), "a current CLI must advertise it");
        from_old.as_object_mut().unwrap().remove("handoff");
        assert!(matches!(new_cli.on_signal(&from_old, None), Inbound::Consumed));
        assert!(new_cli.peer_supports_direct(), "0.9.1 still goes direct");
        assert!(!new_cli.peer_supports_handoff(), "0.9.1 cannot answer path-promote");
    }

    /// A current CLI advertises that it acknowledges identity-expose, and
    /// whether it will send one; both payloads carry it, so a peer that lost
    /// every element copy still learns it from the confirmation. A 0.9.1 CLI
    /// sends neither field: facing it nothing waits for an acknowledgement.
    #[test]
    fn the_expose_advertisement_rides_both_payloads_and_0_9_1_sends_none() {
        let scope = filament_id::IntroScope::Device.to_byte();
        let (mut a, mut b) = enc_dec("brave-otter", "brave-otter", "314", pair_v2_caps(), scope);
        a.set_exposes(true);
        let am = a.take_msg_payload().unwrap();
        let bm = b.take_msg_payload().unwrap();
        assert_eq!(am["expose_ack"], json!(1));
        assert_eq!(am["exposes"], json!(true));
        assert_eq!(bm["expose_ack"], json!(1));
        assert!(bm.get("exposes").is_none(), "a side with no certificate says nothing about one");
        // b loses a's element: the confirmation alone carries the advertisement.
        a.on_signal(&bm, None);
        let ac = a.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        assert_eq!(ac["expose_ack"], json!(1));
        assert_eq!(ac["exposes"], json!(true));
        assert!(matches!(b.on_signal(&ac, Some(B_FPS)), Inbound::Consumed));
        assert!(b.peer_acks_expose() && b.peer_will_expose());
        assert!(!a.peer_will_expose() && a.peer_acks_expose());

        // 0.9.1: the same payload without the two new fields.
        let mut new_cli = Ceremony::new("brave-otter", "314", pair_v2_caps(), scope);
        let mut old = am.clone();
        old.as_object_mut().unwrap().remove("expose_ack");
        new_cli.on_signal(&old, None);
        assert!(!new_cli.peer_acks_expose() && !new_cli.peer_will_expose(),
            "`exposes` without `expose_ack` is not the new protocol");
    }

    /// No compatibility: a payload from a build without the ML-KEM exchange
    /// (an older version, no encapsulation key) refuses the ceremony with a
    /// sentence that says what to do.
    #[test]
    fn a_peer_without_the_kem_exchange_is_refused() {
        let (mut a, mut b) = honest();
        let mut old = b.take_msg_payload().unwrap();
        old["v"] = json!(2);
        old.as_object_mut().unwrap().remove("ek");
        match a.on_signal(&old, None) {
            Inbound::Abort(why) => assert!(why.contains("update both devices"), "{why}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!a.has_k() && a.secret().is_none());
    }

    /// The ciphertext rides the confirmation and is bound into the session
    /// key: a relay that flips one byte of it makes confirmation fail.
    #[test]
    fn a_tampered_ciphertext_fails_confirmation() {
        let (mut a, mut b) = honest();
        let (am, bm) = (a.take_msg_payload().unwrap(), b.take_msg_payload().unwrap());
        b.on_signal(&am, None);
        a.on_signal(&bm, None);
        let mut conf = a.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        let mut ct = b64_decode(conf["ct"].as_str().unwrap()).unwrap();
        ct[7] ^= 0x01;
        conf["ct"] = json!(b64_encode(&ct));
        assert!(matches!(b.on_signal(&conf, Some(B_FPS)), Inbound::Abort(_)));
        assert!(b.secret().is_none());
    }

    /// The confirmed transport is exactly the fingerprint pair the verified
    /// confirmation bound, recorded only on verification. A later copy of the
    /// peer's confirmation that verifies over DIFFERENT fingerprints (a rebuilt
    /// link) is answered as a duplicate and adds no authority for that link.
    #[test]
    fn the_confirmed_transport_is_the_pair_the_confirmation_verified_over() {
        let (mut a, mut b) = honest();
        let a_msg = a.take_msg_payload().unwrap();
        let b_msg = b.take_msg_payload().unwrap();
        b.on_signal(&a_msg, None);
        a.on_signal(&b_msg, None);
        let a_conf = a.take_confirm_payload(A_FPS.0, A_FPS.1).unwrap();
        // Before verification nothing is confirmed.
        assert_eq!(b.confirmed_fingerprints(), None);
        assert!(!b.confirmed_transport(B_FPS.0, B_FPS.1));
        assert!(matches!(b.on_signal(&a_conf, Some(B_FPS)), Inbound::Consumed));
        // Positive control: recorded on verify, in (mine, theirs) order.
        assert!(b.secret().is_some());
        assert_eq!(b.confirmed_fingerprints(), Some(B_FPS));
        assert!(b.confirmed_transport(B_FPS.0, B_FPS.1));
        assert!(!b.confirmed_transport(B_FPS.1, B_FPS.0), "the order is (mine, theirs)");
        // The same K over a rebuilt link's fingerprints: it verifies, so it
        // is answered, but the confirmed transport does not move.
        let rebuilt: (&str, &str) = ("SHA-256 CC", "SHA-256 BB");
        let a_conf_rebuilt = a.confirm_payload(rebuilt.0, rebuilt.1).unwrap();
        let b_view = (rebuilt.1, rebuilt.0);
        assert!(matches!(b.on_signal(&a_conf_rebuilt, Some(b_view)), Inbound::Reply(_)));
        assert_eq!(b.confirmed_fingerprints(), Some(B_FPS));
        assert!(!b.confirmed_transport(b_view.0, b_view.1));
    }
}

#[cfg(test)]
mod pake_partner_tests {
    use super::*;

    #[test]
    fn another_codes_receiver_never_runs_this_ceremony() {
        // Run B: code 2's sender, never claimed, met code 1's receiver in the
        // shared room. Tagged with code 1's nameplate: not ours.
        assert_eq!(pake_partner(None, "r1", true, Some(false), false), PakePartner::NotOurs);
        // Even after our code is claimed, a message for another nameplate is
        // not ours (Run A: code 1's sender latched code 2's receiver).
        assert_eq!(pake_partner(None, "r2", true, Some(false), true), PakePartner::NotOurs);
        // Our claimer's tagged message opens the ceremony.
        assert_eq!(pake_partner(None, "r1", true, Some(true), true), PakePartner::Latch);
        assert_eq!(pake_partner(None, "r1", true, Some(true), false), PakePartner::Latch);
        // An untagged build counts only once our code was claimed.
        assert_eq!(pake_partner(None, "r1", true, None, false), PakePartner::NotOurs);
        assert_eq!(pake_partner(None, "r1", true, None, true), PakePartner::Latch);
        // A confirm cannot open a ceremony.
        assert_eq!(pake_partner(None, "r1", false, Some(true), true), PakePartner::NotOurs);
        // Once latched: only that peer, and nobody else, even with our tag.
        assert_eq!(pake_partner(Some("r1"), "r1", false, Some(true), true), PakePartner::Ours);
        assert_eq!(pake_partner(Some("r1"), "r2", true, Some(true), true), PakePartner::NotOurs);
    }

}
